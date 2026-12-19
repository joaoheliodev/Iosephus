"""Uma EC2 barata com Docker rodando MySQL, MongoDB e a API.

Segurança por padrão:
- nenhuma porta aberta para a internet; acesso por SSM Session Manager (sem SSH, sem chave);
- se quiser abrir o dashboard, passe -c acesso_cidr=SEU.IP/32 (só HTTP 80, só do seu IP);
- disco criptografado, IMDSv2 obrigatório, segredos gerados na própria instância (.env 600).

Os dados dos bancos moram no disco da instância, então nada aqui pode recriá-la sem aviso:
- a imagem (AMI) é fixada no cdk.json. Com "a mais recente", o primeiro deploy depois de a AWS publicar
  uma imagem nova recriaria a máquina e apagaria os bancos;
- proteção contra término e backup diário pelo AWS Backup (35 dias);
- o disco raiz não muda: alterar block_devices de uma instância existente também a recria.

Custo: VPC sem NAT Gateway (que sozinho custaria ~US$ 32/mês) e uma t4g.small.
"""
import re
from pathlib import Path

from aws_cdk import Acknowledgment, Aws, CfnOutput, Fn, RemovalPolicy, Stack, Tags, Token, Validations
from aws_cdk import aws_backup as backup
from aws_cdk import aws_budgets as budgets
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_ssm as ssm
from cdk_nag import NagSuppressions
from constructs import Construct

RAIZ_DO_REPO = Path(__file__).resolve().parents[2]
PARAMETRO_CODIGO = "/iosephus/codigo-s3"
COMPOSE_VERSAO = "v2.32.4"
BUILDX_VERSAO = "v0.20.1"
# SHA-256 dos checksums.txt de cada release. Ao trocar a versão, troque os hashes também
COMPOSE_SHA256 = {"aarch64": "0c4591cf3b1ed039adcd803dbbeddf757375fc08c11245b0154135f838495a2f",
                  "x86_64": "ed1917fb54db184192ea9d0717bcd59e3662ea79db48bff36d3475516c480a6b"}
BUILDX_SHA256 = {"aarch64": "f7d867e9f1a3c00b32dd580f56594e229df05e3fb1b083b7099c91c2e7d2ce1e",
                 "x86_64": "8c38f60308a895fa570f1410e453c5de11aafd65a99fa99965d96d24b6225a78"}

AMI_VALIDA = re.compile(r"^ami-[0-9a-f]{8,17}$")
# Grupo de log que o coletor do CloudWatch pode ler: ARN completo, de qualquer região e conta
GRUPO_DE_LOG = re.compile(r"^arn:aws[a-z-]*:logs:[a-z]{2}(-[a-z]+)+-\d:\d{12}:log-group:[\w#./-]{1,512}(:\*)?$")
AJUDA_AMI = """defina a imagem (AMI) da EC2 em "ami_id" no infra/cdk.json, ou com -c ami_id=ami-...

  Stack novo (Amazon Linux 2023 ARM64, para a t4g):
    aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-arm64 \\
      --query Parameter.Value --output text

  Stack já implantado: use a AMI que a instância roda hoje. Outra AMI recria a máquina e apaga os bancos.
    aws ec2 describe-instances --filters Name=tag:Name,Values=iosephus \\
      --query "Reservations[0].Instances[0].ImageId" --output text"""


def _ligado(valor, padrao: bool) -> bool:
    """Contexto vem como texto (-c chave=false) ou como JSON (cdk.json)."""
    if valor is None or valor == "":
        return padrao
    return str(valor).strip().lower() not in ("false", "0", "nao", "não", "off")


class IosephusStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        ctx = self.node.try_get_context
        email = ctx("email_alerta") or ""
        acesso_cidr = ctx("acesso_cidr") or ""
        orcamento = ctx("orcamento") or "iosephus-20usd"
        tipo = ctx("tipo_instancia") or "t4g.small"
        ami_id = str(ctx("ami_id") or "").strip()
        if not AMI_VALIDA.match(ami_id):
            raise ValueError(AJUDA_AMI)
        if Token.is_unresolved(self.region):
            raise ValueError("defina a região (AWS_REGION ou a região do perfil do AWS CLI): "
                             "a AMI é de uma região só")

        # Rede: 1 zona, só sub-rede pública, sem NAT Gateway
        vpc = ec2.Vpc(self, "Rede", max_azs=1, nat_gateways=0,
                      subnet_configuration=[ec2.SubnetConfiguration(
                          name="publica", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24)])
        # Registro de cada conexão aceita ou recusada: numa investigação, mostra quem falou com a máquina
        logs_de_rede = logs.LogGroup(self, "FluxoDeRedeLogs", retention=logs.RetentionDays.ONE_WEEK,
                                     removal_policy=RemovalPolicy.DESTROY)
        vpc.add_flow_log("FluxoDeRede", destination=ec2.FlowLogDestination.to_cloud_watch_logs(logs_de_rede),
                         traffic_type=ec2.FlowLogTrafficType.ALL)

        sg = ec2.SecurityGroup(self, "Firewall", vpc=vpc, allow_all_outbound=True,
                               description="Iosephus: fechado por padrao; HTTP so do CIDR informado")
        if acesso_cidr:
            sg.add_ingress_rule(ec2.Peer.ipv4(acesso_cidr), ec2.Port.tcp(80), "Dashboard e API")

        # Código do repositório vai para o S3 como asset (funciona com repo privado)
        codigo = s3_assets.Asset(self, "Codigo", path=str(RAIZ_DO_REPO), exclude=[
            "infra", ".git", ".github", ".env", ".env.*", "**/__pycache__", "**/.pytest_cache",
            "**/.venv", "**/venv", "api/tests", "**/node_modules", "coletores/fontes.json"])
        parametro = ssm.StringParameter(self, "CodigoS3", parameter_name=PARAMETRO_CODIGO,
                                        string_value=codigo.s3_object_url,
                                        description="Pacote do código que a EC2 instala")

        papel = iam.Role(self, "PapelInstancia",
                         assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
                         managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name(
                             "AmazonSSMManagedInstanceCore")])
        # Só o pacote deste deploy: o bucket de assets do CDK guarda os de todos os stacks da conta
        papel.add_to_policy(iam.PolicyStatement(
            actions=["s3:GetObject"], resources=[codigo.bucket.arn_for_objects(codigo.s3_object_key)]))
        parametro.grant_read(papel)

        # Coletor do CloudWatch (docker compose --profile coletor): só lê os grupos de log informados, por
        # exemplo o log de auditoria de um RDS. -c coletor_grupos_logs=ARN1,ARN2
        grupos = [g.strip() for g in str(ctx("coletor_grupos_logs") or "").split(",") if g.strip()]
        invalidos = [g for g in grupos if not GRUPO_DE_LOG.match(g)]
        if invalidos:
            raise ValueError(f"coletor_grupos_logs: ARN de grupo de log inválido: {invalidos}. Exemplo: "
                             "arn:aws:logs:sa-east-1:123456789012:log-group:/aws/rds/instance/banco/audit:*")
        if grupos:
            papel.add_to_policy(iam.PolicyStatement(actions=["logs:FilterLogEvents"], resources=grupos))
            curingas = sorted({g for g in grupos if g.endswith(":*")})
            if curingas:
                NagSuppressions.add_resource_suppressions(papel, [{
                    "id": "AwsSolutions-IAM5",
                    "reason": "O ':*' no fim do ARN do grupo de log é a forma que a AWS usa para os streams de "
                              "um grupo; a permissão é só de leitura (FilterLogEvents) e só dos grupos informados",
                    "appliesTo": [f"Resource::{g}" for g in curingas]}], apply_to_children=True)

        dados_usuario = ec2.UserData.for_linux()
        dados_usuario.add_commands(_script_inicial(self.region))

        instancia = ec2.Instance(
            self, "Servidor",
            vpc=vpc, vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC),
            associate_public_ip_address=True,
            instance_type=ec2.InstanceType(tipo),
            machine_image=ec2.MachineImage.generic_linux({self.region: ami_id}),
            security_group=sg, role=papel, user_data=dados_usuario,
            user_data_causes_replacement=False,  # atualizar o código NÃO recria a máquina (nem apaga os bancos)
            require_imdsv2=True,
            disable_api_termination=True,        # nem um terminate por engano apaga os bancos
            block_devices=[ec2.BlockDevice(device_name="/dev/xvda", volume=ec2.BlockDeviceVolume.ebs(
                20, volume_type=ec2.EbsDeviceVolumeType.GP3, encrypted=True, delete_on_termination=True))],
        )
        Tags.of(instancia).add("Name", "iosephus")
        instancia.node.add_dependency(parametro)
        Validations.of(instancia).acknowledge(Acknowledgment(
            id="CloudFormation-Validate::W9010",
            reason="AMI fixa de propósito: com parâmetro ou 'a mais recente', um deploy recriaria a instância"))

        # Backup diário da instância inteira (disco incluído), guardado por 35 dias
        if _ligado(ctx("backup"), padrao=True):
            # O cofre fica quando o stack é removido (RETAIN): um destroy não apaga os backups, que expiram
            # sozinhos em 35 dias. O nome leva o ID do stack: o mesmo em toda atualização e outro se o stack
            # for recriado. Com nome fixo, o cofre que ficou travaria o deploy seguinte ("already exists").
            id_do_stack = Fn.select(2, Fn.split("/", Aws.STACK_ID))
            cofre = backup.BackupVault(self, "CofreBackup", backup_vault_name=f"iosephus-{id_do_stack}",
                                       removal_policy=RemovalPolicy.RETAIN)
            plano = backup.BackupPlan.daily35_day_retention(self, "BackupDiario", cofre)
            plano.add_selection("Instancia", resources=[backup.BackupResource.from_ec2_instance(instancia)])
            NagSuppressions.add_resource_suppressions(plano, [{
                "id": "AwsSolutions-IAM4",
                "reason": "Política gerenciada pela AWS para o próprio AWS Backup criar e restaurar backups"}],
                apply_to_children=True)

        # Corte de gastos: ao atingir 90% do orçamento, a AWS desliga a EC2 sozinha (só no laboratório:
        # em produção, isso seria um botão de desligar o monitoramento)
        if email:
            papel_orcamento = iam.Role(
                self, "PapelOrcamento",
                assumed_by=iam.ServicePrincipal("budgets.amazonaws.com"),
                managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSBudgetsActions_RolePolicyForResourceAdministrationWithSSM")])
            NagSuppressions.add_resource_suppressions(papel_orcamento, [{
                "id": "AwsSolutions-IAM4",
                "reason": "Política gerenciada pela AWS para a ação de orçamento parar a EC2 via SSM"}])
            budgets.CfnBudgetsAction(
                self, "DesligarAoEstourar",
                budget_name=orcamento,
                action_type="RUN_SSM_DOCUMENTS",
                approval_model="AUTOMATIC",
                notification_type="ACTUAL",
                action_threshold=budgets.CfnBudgetsAction.ActionThresholdProperty(type="PERCENTAGE", value=90),
                execution_role_arn=papel_orcamento.role_arn,
                definition=budgets.CfnBudgetsAction.DefinitionProperty(
                    ssm_action_definition=budgets.CfnBudgetsAction.SsmActionDefinitionProperty(
                        subtype="STOP_EC2_INSTANCES", region=self.region,
                        instance_ids=[instancia.instance_id])),
                subscribers=[budgets.CfnBudgetsAction.SubscriberProperty(type="EMAIL", address=email)],
            )

        NagSuppressions.add_resource_suppressions(papel, [{
            "id": "AwsSolutions-IAM4",
            "reason": "AmazonSSMManagedInstanceCore: acesso pelo Session Manager, sem SSH nem porta aberta"}])
        NagSuppressions.add_resource_suppressions(instancia, [{
            "id": "AwsSolutions-EC28",
            "reason": "Laboratório: o monitoramento detalhado (métricas a cada minuto) é cobrado à parte"}])

        regiao = self.region
        iid = instancia.instance_id
        CfnOutput(self, "InstanciaId", value=iid)
        CfnOutput(self, "Atualizar", description="Instala a versão do código do último cdk deploy",
                  value=(f"aws ssm send-command --region {regiao} --instance-ids {iid} "
                         "--document-name AWS-RunShellScript "
                         "--parameters commands=/opt/iosephus/atualizar.sh"))
        CfnOutput(self, "TunelDashboard", description="Abre http://localhost:8000 sem expor porta",
                  value=(f"aws ssm start-session --region {regiao} --target {iid} "
                         "--document-name AWS-StartPortForwardingSession "
                         "--parameters portNumber=80,localPortNumber=8000"))
        CfnOutput(self, "Terminal", value=f"aws ssm start-session --region {regiao} --target {iid}")
        CfnOutput(self, "Desligar", value=f"aws ec2 stop-instances --region {regiao} --instance-ids {iid}")
        CfnOutput(self, "Ligar", value=f"aws ec2 start-instances --region {regiao} --instance-ids {iid}")
        CfnOutput(self, "IpPublico", value=(
            f"aws ec2 describe-instances --region {regiao} --instance-ids {iid} "
            "--query Reservations[0].Instances[0].PublicIpAddress --output text"))


def _script_inicial(regiao: str) -> str:
    """Roda uma vez, no primeiro boot. O que muda entre versões fica em scripts/atualizar_ec2.sh, no
    próprio código; aqui só o que a máquina precisa para baixá-lo."""
    return f"""set -euxo pipefail
dnf install -y docker unzip
systemctl enable --now docker

# Docker Compose e Buildx (o Amazon Linux 2023 não traz os plugins)
ARQ=$(uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')
case "$(uname -m)" in
  aarch64) COMPOSE_SHA={COMPOSE_SHA256["aarch64"]}; BUILDX_SHA={BUILDX_SHA256["aarch64"]} ;;
  x86_64)  COMPOSE_SHA={COMPOSE_SHA256["x86_64"]}; BUILDX_SHA={BUILDX_SHA256["x86_64"]} ;;
  *) echo "arquitetura sem hash conhecido: $(uname -m)" >&2; exit 1 ;;
esac
PLUGINS=/usr/local/lib/docker/cli-plugins
mkdir -p "$PLUGINS"
curl -fsSL "https://github.com/docker/compose/releases/download/{COMPOSE_VERSAO}/docker-compose-linux-$(uname -m)" \\
  -o "$PLUGINS/docker-compose.baixado"
curl -fsSL "https://github.com/docker/buildx/releases/download/{BUILDX_VERSAO}/buildx-{BUILDX_VERSAO}.linux-$ARQ" \\
  -o "$PLUGINS/docker-buildx.baixado"
# Rodam como root: só instala se o SHA-256 bater com o fixado no código
printf '%s  %s\\n' "$COMPOSE_SHA" "$PLUGINS/docker-compose.baixado" "$BUILDX_SHA" "$PLUGINS/docker-buildx.baixado" \\
  | sha256sum -c - || {{ rm -f "$PLUGINS"/*.baixado; exit 1; }}
mv "$PLUGINS/docker-compose.baixado" "$PLUGINS/docker-compose"
mv "$PLUGINS/docker-buildx.baixado" "$PLUGINS/docker-buildx"
chmod 755 "$PLUGINS/docker-compose" "$PLUGINS/docker-buildx"

# 2 GB de swap: folga para MySQL + MongoDB em 2 GB de RAM
if [ ! -f /swapfile ]; then
  dd if=/dev/zero of=/swapfile bs=1M count=2048 && chmod 600 /swapfile
  mkswap /swapfile && swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

mkdir -p /opt/iosephus
cat > /opt/iosephus/atualizar.sh <<'FIM'
#!/bin/bash
# Baixa o código do último cdk deploy e passa a vez para scripts/atualizar_ec2.sh, que vem nele.
set -euo pipefail
cd /opt/iosephus
URL=$(aws ssm get-parameter --region {regiao} --name {PARAMETRO_CODIGO} --query Parameter.Value --output text)
ZIP=$(mktemp)   # nome imprevisível: um /tmp/iosephus.zip fixo aceitaria symlink plantado
trap 'rm -f "$ZIP"' EXIT
aws s3 cp --region {regiao} --only-show-errors "$URL" "$ZIP"
rm -rf app.novo && mkdir app.novo && unzip -q "$ZIP" -d app.novo
bash app.novo/scripts/atualizar_ec2.sh
FIM
chmod 700 /opt/iosephus/atualizar.sh
/opt/iosephus/atualizar.sh
"""
