# Cópia de segurança do painel

Os incidentes, o histórico e as provas só existem nos volumes do Docker da máquina onde o painel roda. Se o disco falhar, eles se perdem. Dois scripts cuidam disso. Rode os dois de qualquer pasta, com o painel ligado.

## Copiar

```bash
./scripts/copiar_dados.sh                      # em ~/iosephus-copias
./scripts/copiar_dados.sh /run/media/eu/PEN    # num pendrive ou noutro disco (a pasta já precisa existir)
GUARDAR=30 ./scripts/copiar_dados.sh           # guarda as 30 últimas (o padrão é 14) e apaga as mais velhas
```

Sai um arquivo só, `iosephus-AAAA-MM-DD_HHMMSS.tar`, que leva:
- o MySQL inteiro (incidentes, histórico, contas, regras, coletores);
- o MongoDB (eventos, alertas, evidências), menos os contadores de tentativas de login, que vencem em minutos;
- o ponto onde o coletor do CloudWatch parou de ler;
- um manifesto com a contagem de cada tabela e o SHA-256 de cada parte.

A API não para. O motor fica pausado por alguns segundos, porque ele grava nos dois bancos e a cópia precisa pegar os dois no mesmo ponto. Logo depois, o `docker compose ps` pode mostrar o motor como `unhealthy`: ele volta a `healthy` na próxima conferência, em até 30 segundos.

**Guarde à parte:**
- **O `.env`**, num gerenciador de senhas. Ele não vai na cópia de propósito. Sem a `MFA_CHAVE` dele, os dados voltam, mas cada pessoa precisa cadastrar o autenticador de novo (`mfa-ativar`).
- O `docker-compose.override.yml` e o `coletores/fontes.json`, se você usa.

**Trate a cópia como o painel.** Ela não tem senha em texto, mas tem os hashes das senhas, IPs e e-mails. O arquivo nasce legível só pelo dono. Não ponha em repositório nem em pasta compartilhada. E uma cópia no mesmo disco não protege contra a falha do disco: leve para outro.

## Testar uma cópia

```bash
./scripts/voltar_dados.sh --ensaio ~/iosephus-copias/iosephus-2026-12-29_190000.tar
```

Sobe os dois bancos num projeto Docker à parte (`iosephus-ensaio`), devolve a cópia neles, confere e apaga tudo. O painel não é tocado. Três coisas têm de bater:
1. o arquivo está inteiro (SHA-256);
2. cada tabela e coleção voltou com o mesmo número de linhas ou documentos;
3. a cadeia de provas fecha: o hash de cada linha do histórico e de cada evidência é refeito.

O item 3 também roda sozinho, no painel ligado: `docker compose exec api python -m app.cli conferir`.

## Voltar

```bash
./scripts/voltar_dados.sh ~/iosephus-copias/iosephus-2026-12-29_190000.tar
```

**Troca** os dados do painel pelos da cópia. Antes, mostra o que vai ser trocado, pede para escrever `VOLTAR` e guarda os dados de agora em `iosephus-antes-de-voltar-DATA.tar`, na mesma pasta (esse a limpeza nunca apaga). Depois:
- as senhas voltam a ser as da data da cópia, e todas as sessões são encerradas;
- o coletor do CloudWatch relê desde o ponto da cópia, sem duplicar, enquanto a AWS ainda tiver os logs. Os eventos que outros coletores mandaram depois da cópia não voltam;
- eventos com mais de 180 dias vencem de novo, como sempre. As evidências ficam.

Se algo falhar no meio, o painel fica parado de propósito e o script diz com qual arquivo tentar de novo.

**Num computador novo:** clone o repositório, ponha o `.env` guardado (ou gere outro), rode o `voltar_dados.sh` e depois `docker compose up -d`.

A cópia só volta num código com a mesma versão do schema. Antes de uma atualização que mude o schema, guarde também o número do commit (`git rev-parse HEAD`).

## Todo dia, sozinho

No Linux com systemd, dois arquivos em `~/.config/systemd/user/`. Troque `CAMINHO` pela pasta do painel:

```ini
# iosephus-copia.service
[Service]
Type=oneshot
ExecStart=CAMINHO/scripts/copiar_dados.sh
```

```ini
# iosephus-copia.timer
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload && systemctl --user enable --now iosephus-copia.timer
systemctl --user start iosephus-copia.service && journalctl --user -u iosephus-copia.service -n 5
```

`Persistent=true` faz a cópia perdida rodar quando o computador ligar.
