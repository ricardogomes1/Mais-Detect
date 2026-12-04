# Mais Detect — Módulo de proteção (v0.6)

Uma ferramenta **Mais Dados**.

Módulo PowerShell para Windows que **bloqueia ataques possíveis**, sempre **reversível** e separado **por cliente**. Ações manuais pedem **confirmação**; o bloqueio de força bruta tem um **modo automático** (ligado por padrão em todos os clientes).

## O que faz

| Área | Ver (não muda nada) | Agir (pede confirmação) |
|---|---|---|
| Portas expostas | `Get-MDExposedPort [-SomenteRisco]`, `Invoke-MDPortWatch` (só avisa) | `Block-MDPort -Porta 445`, `Invoke-MDPortPolicy` (só manual, com confirmação) |
| Força bruta (login) | `Get-MDFailedLogon -JanelaMinutos 60` | `Block-MDRemoteIP -Ip 1.2.3.4`, `Invoke-MDBruteForceProtection` |
| Modo automático | `Get-MDAction` / `auto.log` | `Install-MDAutoProtection [-IntervaloMinutos 5]` |
| Reforço de configurações | `Get-MDHardeningStatus` | `Set-MDHardening [-Reforco SMBv1Desligado,RdpNla]` |
| Histórico / desfazer | `Get-MDAction [-ClientId x] [-Status Todas]` | `Undo-MDAction -Id <id>`, `Undo-MDAction -ClientId x -Todas` |
| Relatório central | `Export-MDReport` | — |

Reforços disponíveis: `FirewallLigado`, `AuditoriaFalhaLogon`, `SMBv1Desligado`, `RdpNla`, `LlmnrDesligado`, `AutoRunDesligado`, `WDigestDesligado`, `ConvidadoDesligado`.

## Novidades da v0.5

### Listas de atacantes (bloqueio preventivo)
- Usa a **Spamhaus DROP** (IPv4 e IPv6): redes sequestradas ou controladas por criminosos. O uso é livre, inclusive comercial, com duas condições: dar crédito à Spamhaus (o painel mostra a fonte e a cópia baixada guarda o aviso de copyright) e **não usar o nome Spamhaus em material de venda**. A Spamhaus pode revogar o uso.
- A lista é baixada no máximo 1 vez por dia, pela tarefa periódica. As regras de firewall bloqueiam entrada e saída e são trocadas sem deixar intervalo desprotegido. Se o download falhar, as regras anteriores continuam valendo.
- Nunca bloqueia a lista liberada do cliente nem redes locais ou reservadas.
- Dá para acrescentar listas próprias (`FontesPersonalizadas`, só https, um IP/CIDR por linha). A licença dessas listas fica por sua conta.
- Comandos: `Update-MDThreatList -Forcar` e `Get-MDThreatListStatus`.

### Ransomware
- **Arquivos-isca** `!MaisDetect-nao-apagar.docx/.xlsx` nas pastas Documentos. Ninguém deveria mexer neles; se forem alterados, renomeados ou apagados, a resposta é imediata.
- **Apagar cópias de sombra ou backup** (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit recoveryenabled no`), detectado pelo evento 4688 com linha de comando, que a instalação liga.
- **Cópias de sombra sumindo** (de 2 ou mais para 0).
- **Renomeação em massa** em C:\Users (padrão: 100 arquivos em 10 s). Por padrão **só alerta**, porque pode ser o próprio usuário.
- **Resposta**, toda reversível com `Undo-MDAction`: alerta crítico, bloqueio de SMB de saída (445/139, protege as pastas da rede) e **suspensão** (pausa) do processo suspeito. O processo não é encerrado, então dá para retomá-lo se for alarme falso. Processos essenciais do Windows nunca são suspensos.
- Tudo roda na tarefa `\MaisDetect\Protecao ransomware (vigia)` (SYSTEM, sempre ligada, reinicia sozinha).
- Atenção: a auditoria de criação de processos gera mais eventos no log Security. Vale aumentar o tamanho do log (ex.: 256 MB) para não perder o histórico de logins.

### Alertas
- Cada alerta (força bruta, ransomware, falha nas listas) vira uma linha em `C:\ProgramData\MaisDetect\protect-alertas.jsonl` e um evento no log Application, origem `MaisDetect Protect` (1001 Info, 2001 Alerta, 3001 Crítico), para RMM ou envio por e-mail/Telegram.
- `Get-MDProtectAlert -Desde <data ISO>` devolve só os alertas novos.

### Assinatura digital
- Veja `assinatura\LEIAME-ASSINATURA.md` e `assinatura\Assinar-Scripts.ps1`. Para o painel: `Get-MDSignatureStatus`.

## Uso pelo painel do Mais Detect (aba Proteção)

O painel chama estas funções (todas aceitam `-Confirm:$false` e devolvem objetos prontos para JSON, com datas em texto ISO):

| Função | O que faz |
|---|---|
| `Get-MDProtectionStatus` | Estado: instalada, cliente, lista liberada, intervalo, regras, tarefas, bloqueios ativos, alertas de portas, últimas linhas do log |
| `Get-MDSuggestedAllowlist` | Redes desta máquina em CIDR, para sugerir a lista liberada |
| `Install-MDProtection -ClientId -ClientName -Allowlist [-IntervaloMinutos 5] [-PortasPermitidas] [-SemRansomware] [-SemListas]` | Instala/reinstala: política, auditorias, iscas e as 3 tarefas |
| `Uninstall-MDProtection [-RemoverBloqueios]` | Remove as tarefas (e, com o switch, desbloqueia os IPs). Não mexe em correções nem portas fechadas |
| `Unblock-MDIP -Id` | Desbloqueia um IP |
| `Get-MDProtectAlert [-Horas 24] [-Desde iso] [-GravidadeMinima Critico]` | Alertas do Protect |
| `Update-MDThreatList -Forcar` / `Get-MDThreatListStatus` | Atualizar e ver as listas de atacantes |
| `Get-MDRansomwareStatus` | Vigia, iscas, respostas ativas e último alerta de ransomware |
| `Get-MDSignatureStatus` | Situação da assinatura de cada script |
| `Set-MDBlockingConfig [-ListasAtivas $true] [-SpamhausAtivo $false] [-FontesPersonalizadas @(@{Nome='x';Url='https://...'})] [-IntervaloPersonalizadasHoras 6] [-LimiteFalhas] [-JanelaMinutos] [-DuracaoBloqueioHoras 0]` | Muda listas e força bruta sem reinstalar (0 h = bloqueio permanente) |
| `Stop-MDBlocking` / `Start-MDBlocking` | Pausa/retoma os bloqueios de IP e listas (desabilita as regras; força bruta só registra). Portas fechadas, correções e ransomware continuam |

**Emergência:** `Desinstalar-Protect-Emergencia.cmd` (dois cliques) remove as tarefas e desbloqueia todos os IPs, mesmo sem o painel. Também desliga "Manter a proteção sempre ativa" no `config.json` do Mais Detect, para ele não reinstalar a proteção sozinho; religue pela aba Bloqueio.

## Como funciona a segurança das ações

- **Confirmação:** toda função que muda a máquina usa `ConfirmImpact = 'High'`, então o PowerShell pergunta antes de cada ação. `-WhatIf` mostra o que seria feito sem fazer.
- **Reversível:** cada ação vai para `C:\ProgramData\MaisDetect\journal.json` com o que é preciso para desfazer (nome da regra de firewall, valor anterior do registro etc.). `Undo-MDAction` restaura o estado anterior, inclusive apagando valores de registro que não existiam antes.
- **Por cliente:** a política (`policy.json`) traz o `ClientId`. Toda regra de firewall é criada no grupo `MaisDetect` com nome `MaisDetect-<ClientId>-...`, e todo registro do diário leva o `ClientId`. Dá para desfazer tudo de um cliente com um comando.
- **Allowlist:** IPs/redes da allowlist do cliente nunca são bloqueados (loopback sempre incluído).
- **Regras de força bruta:** um IP é bloqueado se tiver **2 ou mais falhas de login em 3 segundos** (`RajadaFalhas` / `RajadaSegundos`, ninguém digita a senha de novo tão rápido) **ou** passar de `LimiteFalhas` falhas em `JanelaMinutos`. A allowlist sempre vale.
- **Bloqueio quase na hora:** além da rodada a cada 5 min, `Install-MDAutoProtection` cria a tarefa `\MaisDetect\Protecao forca bruta (evento)`, disparada pelo próprio evento 4625. O bloqueio acontece poucos segundos depois da segunda falha (tempo de abrir o PowerShell).
- **Modo automático (força bruta):** `Install-MDAutoProtection` (pede confirmação uma vez) liga a auditoria de falhas de logon, copia o módulo para `C:\ProgramData\MaisDetect\modulo` e cria a tarefa agendada `\MaisDetect\Protecao forca bruta`, que roda como SYSTEM a cada 5 min: bloqueia IPs acima do limite **sem perguntar** e remove bloqueios vencidos. Também roda `Invoke-MDPortWatch`, que **só avisa** sobre portas de risco expostas (em `auto.log` e `alertas-portas.json`) e nunca bloqueia, porque uma porta pode estar aberta de propósito. Portas abertas de propósito vão em `PortasPermitidas` na política para não gerar aviso. Travas: allowlist, prazo do bloqueio, máximo de bloqueios por rodada (`MaxBloqueiosPorRodada`, padrão 20). Cada bloqueio vai para o diário (motivo começa com `[auto]`) e para `C:\ProgramData\MaisDetect\auto.log`. Para desligar num cliente: `"Automatico": false` na política. Para remover a tarefa: `Undo-MDAction -Id <id da tarefa>`.
- **Bloqueio de IP com prazo:** padrão de 24 h (configurável). `Remove-MDExpiredBlock` remove os vencidos e pode rodar numa tarefa agendada.

## Uso rápido (PowerShell como Administrador)

```powershell
Import-Module .\MaisDetect.Protect.psd1

# 1. Instalar a política do cliente nesta máquina
Install-MDPolicy -Path .\politicas\exemplo-cliente.json

# 2. Ver o panorama
Get-MDExposedPort -SomenteRisco | Format-Table
Get-MDHardeningStatus | Format-Table Reforco, Conforme, Atual
Get-MDFailedLogon -JanelaMinutos 1440 | Format-Table

# 3. Simular e depois aplicar
Invoke-MDBruteForceProtection -WhatIf
Invoke-MDBruteForceProtection          # pergunta IP a IP
Set-MDHardening                        # aplica os reforços da política, um a um
Get-MDExposedPort -SomenteRisco | Block-MDPort

# 4. Ligar o modo automático (tarefa agendada a cada 5 min)
Install-MDAutoProtection

# 5. Desfazer
Get-MDAction | Format-Table Id, Tipo, Alvo, ClientId, CriadoEm
Undo-MDAction -Id <id>
Undo-MDAction -ClientId cliente-exemplo -Todas
```

## Testes

```powershell
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force -SkipPublisherCheck
Invoke-Pester .\tests -Output Detailed
```
Os testes simulam o firewall e usam uma chave em `HKCU`, então não mudam a máquina nem pedem Administrador.

## Suposições desta versão (a confirmar)

1. **PowerShell 5.1+** (vem em todo Windows 10/11 e Server 2016+). Sem instalar nada.
2. **Só a força bruta é automática.** Portas e reforços continuam pedindo confirmação. O modo automático vem ligado no padrão para todos os clientes (decisão do Ricardo em 04/12/2026).
3. **Bloqueio de porta vale para qualquer origem.** O Windows dá prioridade a regras de bloqueio sobre regras de permissão, então "bloquear para todos menos a allowlist" exige outro desenho (v2).
4. **Rajada de 2 falhas em 3 s pode pegar máquinas legítimas da rede**: um Windows que tenta mapear uma pasta com senha errada às vezes gera 2 eventos 4625 seguidos. Por isso a rede interna do cliente deve estar na allowlist (o exemplo já tem 192.168.0.0/16 e 10.0.0.0/8).
5. **Força bruta usa o evento 4625** (logon com falha) do log Security. Se a auditoria de falhas de logon estiver desligada, nada aparece.
6. **Auditoria de logon** é lida pelo GUID e pela coluna numérica do `auditpol /backup`, para funcionar em Windows em português ou inglês. O desfazer restaura o backup inteiro da política de auditoria feito antes da mudança.
7. **Política de bloqueio de conta** (lockout) não foi incluída: o `net accounts` sai traduzido conforme o idioma do Windows e precisa de outra abordagem (`secedit`).
8. O diário fica em `ProgramData`. Ainda não restringimos as permissões da pasta. O diário tem trava de arquivo (`journal.lock`) para as tarefas e o administrador não gravarem ao mesmo tempo.

## Próximos passos sugeridos

- Envio do `Export-MDReport` para um painel central multi-cliente.
- Restringir permissões de `C:\ProgramData\MaisDetect` a Administradores e SYSTEM.
