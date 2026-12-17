# Mais Detect para Linux 1.2 (cliente de análise)

Uma ferramenta **Mais Dados**.

Analisa uma máquina Linux e a rede dela **só lendo**, mostra o resultado no terminal, manda para o Mais Detect Central e sai. Não instala nada, não cria serviço, não mexe em firewall, SSH, sysctl ou qualquer configuração.

## Como usar

O arquivo pronto é gerado pela Central, na página do cliente, em **Analisar máquinas deste cliente > Baixar análise Linux (.sh)**. Ele já vem com o nome do cliente, o endereço da Central, um token próprio e a impressão digital do certificado da Central.

```
scp MaisDetect-Cliente-analise-linux.sh opc@servidor:/tmp/
ssh opc@servidor
sudo sh /tmp/MaisDetect-Cliente-analise-linux.sh
```

Opções:

| Opção | O que faz |
|---|---|
| `--faixas 10.0.0.0/24,10.0.1.0/24` | Redes a analisar (padrão: as redes privadas desta máquina, /24). Só redes privadas, até 4096 endereços. |
| `--sem-rede` | Só esta máquina, sem analisar a rede. |
| `--json /root/resultado.json` | Também guarda o resultado completo neste arquivo. |
| `--sem-instalar-python` | No Oracle Linux 7 (só traz Python 2.7) o arquivo instala o `python3` do repositório oficial sozinho, só durante a análise, e remove no fim. Esta opção desliga isso. |

Sem a Central (só ver o resultado): `sudo sh analisar.sh` direto desta pasta.

## O que é analisado

- **Esta máquina:** sistema e suporte, atualizações pendentes (de segurança também) e atualização automática, firewall (firewalld, nftables, iptables, ufw), portas abertas para a rede, SSH (root por senha, senha vazia, tentativas, X11), contas (UID 0, sem senha, sudo sem senha), tentativas de força bruta no log, kernel (sysctl), serviços inseguros, permissões de arquivos sensíveis, discos e inventário.
- **A rede:** aparelhos (ping, ARP e portas), tipo (Windows, Linux, impressora, câmera, roteador...), portas, e problemas como SMB1, SMB sem assinatura, RDP sem NLA, VNC sem senha, Telnet, FTP anônimo, bancos de dados e Docker abertos, SNMP public, painéis sem HTTPS e rede plana (IoT junto dos computadores). Os mesmos códigos da análise de rede do Mais Detect para Windows.
- **Análise profunda da rede (1.2, a mesma do agente Windows 0.12):** cerca de 1.400 portas por aparelho; versão de cada serviço (banner, MySQL, SQL Server); falhas conhecidas por versão (vsftpd 2.3.4, regreSSHion, Apache 2.4.49/50, Heartbleed, PHP, Jenkins, Exchange, Tomcat/Ghostcat, Samba, Webmin, DVRs e roteadores, BlueKeep, EternalBlue, SMBGhost e outras); TLS (SSL 3.0, TLS 1.0/1.1, cifras fracas, certificado vencido, fraco ou autoassinado); SSH (algoritmos fracos, Terrapin); web (.git, .env, server-status, phpinfo, phpMyAdmin, Tomcat Manager, Actuator, listagem de diretório e outros, só com GET); SNMP (detalhes e comunidade "private"); UPnP, mDNS e versão do DNS; LDAP (leitura anônima, nível funcional do AD); SMB (sessão anônima e pastas abertas sem senha). Não tenta senhas, não explora falha e não derruba serviço.

## Requisitos

- root (o arquivo pede `sudo` sozinho);
- Python 3.6 ou mais novo. No **Oracle Linux 8 e 9** já vem (se o `python3` não estiver instalado, usa o `/usr/libexec/platform-python` do sistema). No **Oracle Linux 7** só vem o Python 2.7: o arquivo instala o `python3` sozinho durante a análise (precisa de acesso ao yum.oracle.com ou ao repositório local; o pacote é removido no fim). Testado de ponta a ponta no Oracle Linux 8.10 (Python 3.6.8), no Oracle Linux 7.9 com o python3 do repositório (Python 3.6.8, OpenSSL 1.0.2k) e no Ubuntu 24.04.

## Segurança

- O envio é HTTPS e confere a impressão digital (SHA-256) do certificado da Central antes de mandar: com outro certificado no meio, nada é enviado.
- O token fica só na pasta temporária durante a execução, que é apagada no fim. Revogue o arquivo na Central quando a análise acabar ou se ele vazar.
- `maisdetect.py` também tem o agente completo (serviço com proteção), que a Central não usa: o arquivo gerado roda só o comando `analisar`.
