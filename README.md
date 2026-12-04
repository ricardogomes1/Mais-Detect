# Mais Detect

Ferramenta da **Mais Dados** para Windows (PowerShell 5.1) que mostra o panorama de vulnerabilidades da máquina e bloqueia possíveis ataques.

## As três partes

- **[mais-detect](mais-detect/)**: monitor contínuo que roda em cada máquina. Verificação rápida a cada 5 min e completa a cada 15 min, com painel em `http://localhost:8787` (vulnerabilidades, portas, correções, proteção, bloqueio, alertas e inventário). Veja o [LEIAME](mais-detect/LEIAME.md).
- **[mais-detect-protect](mais-detect-protect/)**: módulo de proteção usado pelo Detect. Bloqueia força bruta automaticamente, aplica reforços de segurança, fecha portas (sempre manual e com desfazer), usa listas de IPs atacantes e assina os scripts. Veja o [README](mais-detect-protect/README.md).
- **[mais-detect-central](mais-detect-central/)**: servidor central multi-cliente que recebe o estado de todas as máquinas, mostra o painel geral e gera o relatório mensal em PDF. Veja o [LEIAME](mais-detect-central/LEIAME.md).

## Observação

Os scripts são salvos em UTF-8 com BOM e quebras de linha CRLF, exigidos pelo Windows PowerShell 5.1. O `.gitattributes` impede o Git de convertê-los. Não envie para o repositório arquivos com segredos (como `alertas.json`).
