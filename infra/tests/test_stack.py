"""Testes do stack: o template que a AWS vai receber, conferido sem conta e sem credenciais.

  cd infra && pip install -r requirements-dev.txt && python -m pytest -q
"""
import json

import aws_cdk as cdk
import pytest
from aws_cdk import assertions
from cdk_nag import AwsSolutionsChecks

from iosephus_infra.stack import IosephusStack

AMBIENTE = cdk.Environment(account="111111111111", region="us-east-1")
AMI = "ami-0123456789abcdef0"


def _stack(**contexto):
    app = cdk.App(context={"ami_id": AMI, **contexto})
    return app, IosephusStack(app, "Iosephus", env=AMBIENTE)


def _modelo(**contexto) -> assertions.Template:
    return assertions.Template.from_stack(_stack(**contexto)[1])


def test_sem_ami_explicita_nao_sintetiza():
    with pytest.raises(ValueError, match="ami_id"):
        IosephusStack(cdk.App(), "Iosephus", env=AMBIENTE)
    with pytest.raises(ValueError, match="ami_id"):
        IosephusStack(cdk.App(context={"ami_id": "a-mais-recente"}), "Iosephus", env=AMBIENTE)


def test_sem_regiao_nao_sintetiza():
    with pytest.raises(ValueError, match="região"):
        IosephusStack(cdk.App(context={"ami_id": AMI}), "Iosephus")


def test_instancia_nao_e_recriada_nem_apagada_por_engano():
    modelo = _modelo()
    modelo.has_resource_properties("AWS::EC2::Instance", {
        "ImageId": AMI,
        "DisableApiTermination": True,
        # O disco raiz é o de sempre: mudar block_devices de uma instância existente também a recria
        "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
            "DeleteOnTermination": True, "Encrypted": True, "VolumeSize": 20, "VolumeType": "gp3"}}],
    })
    modelo.has_resource_properties("AWS::EC2::LaunchTemplate", {
        "LaunchTemplateData": {"MetadataOptions": {"HttpTokens": "required"}}})  # IMDSv2


def test_fechado_por_padrao():
    _modelo().has_resource_properties("AWS::EC2::SecurityGroup",
                                      {"SecurityGroupIngress": assertions.Match.absent()})
    _modelo(acesso_cidr="203.0.113.7/32").has_resource_properties("AWS::EC2::SecurityGroup", {
        "SecurityGroupIngress": [assertions.Match.object_like(
            {"CidrIp": "203.0.113.7/32", "FromPort": 80, "ToPort": 80, "IpProtocol": "tcp"})]})


def test_instancia_le_so_o_pacote_deste_deploy():
    declaracoes = [d for p in _modelo().find_resources("AWS::IAM::Policy").values()
                   for d in p["Properties"]["PolicyDocument"]["Statement"]]
    s3 = [d for d in declaracoes if any(str(a).startswith("s3:") for a in
                                        (d["Action"] if isinstance(d["Action"], list) else [d["Action"]]))]
    assert [d["Action"] for d in s3] == ["s3:GetObject"]           # sem curingas como s3:GetObject*
    recurso = json.dumps(s3[0]["Resource"])
    assert recurso.endswith('.zip"]]}') and "/*" not in recurso   # um objeto, não o bucket inteiro


def test_backup_diario_da_instancia():
    modelo = _modelo()
    modelo.resource_count_is("AWS::Backup::BackupPlan", 1)
    modelo.resource_count_is("AWS::Backup::BackupSelection", 1)
    _modelo(backup="false").resource_count_is("AWS::Backup::BackupPlan", 0)


def test_backups_sobrevivem_ao_destroy_sem_travar_o_proximo_deploy():
    cofres = _modelo().find_resources("AWS::Backup::BackupVault")
    assert len(cofres) == 1
    cofre = next(iter(cofres.values()))
    assert cofre["DeletionPolicy"] == "Retain"
    # Nome com o ID do stack: recriar o stack não colide com o cofre que ficou do anterior
    assert "AWS::StackId" in json.dumps(cofre["Properties"]["BackupVaultName"])


def test_conexoes_de_rede_ficam_registradas():
    _modelo().has_resource_properties("AWS::EC2::FlowLog", {"TrafficType": "ALL"})


def test_atualizacao_mora_no_codigo_versionado():
    instancia = next(iter(_modelo().find_resources("AWS::EC2::Instance").values()))
    assert "scripts/atualizar_ec2.sh" in json.dumps(instancia["Properties"]["UserData"])


def test_cdk_nag_sem_apontamentos_pendentes():
    """Todo apontamento do cdk-nag foi corrigido ou suprimido com o motivo escrito no stack."""
    app, stack = _stack(email_alerta="soc@example.com")
    cdk.Aspects.of(app).add(AwsSolutionsChecks())
    anotacoes = assertions.Annotations.from_stack(stack)
    padrao = assertions.Match.string_like_regexp("AwsSolutions-.*")
    pendentes = anotacoes.find_error("*", padrao) + anotacoes.find_warning("*", padrao)
    assert pendentes == [], [p.entry.data for p in pendentes]


GRUPO_RDS = "arn:aws:logs:sa-east-1:222222222222:log-group:/aws/rds/instance/agrogestor/audit:*"


def test_coletor_le_so_os_grupos_de_log_informados():
    def leituras(modelo):
        return [d for p in modelo.find_resources("AWS::IAM::Policy").values()
                for d in p["Properties"]["PolicyDocument"]["Statement"] if "logs:FilterLogEvents" in json.dumps(d)]
    assert leituras(_modelo()) == []                       # sem o contexto, nenhuma permissão nova
    [declaracao] = leituras(_modelo(coletor_grupos_logs=GRUPO_RDS + ", arn:aws:logs:sa-east-1:222222222222:"
                                                                     "log-group:/agrogestor/campo/seguranca"))
    assert declaracao["Action"] == "logs:FilterLogEvents"
    assert declaracao["Resource"] == [GRUPO_RDS, "arn:aws:logs:sa-east-1:222222222222:log-group:/agrogestor/campo/seguranca"]
    with pytest.raises(ValueError, match="coletor_grupos_logs"):
        _modelo(coletor_grupos_logs="*")
    with pytest.raises(ValueError, match="coletor_grupos_logs"):
        _modelo(coletor_grupos_logs="arn:aws:logs:sa-east-1:222222222222:log-group:*")


def test_cdk_nag_com_o_coletor_ligado():
    app, stack = _stack(email_alerta="soc@example.com", coletor_grupos_logs=GRUPO_RDS)
    cdk.Aspects.of(app).add(AwsSolutionsChecks())
    anotacoes = assertions.Annotations.from_stack(stack)
    padrao = assertions.Match.string_like_regexp("AwsSolutions-.*")
    pendentes = anotacoes.find_error("*", padrao) + anotacoes.find_warning("*", padrao)
    assert pendentes == [], [p.entry.data for p in pendentes]
