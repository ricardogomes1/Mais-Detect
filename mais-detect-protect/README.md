# Mais Detect — Módulo de proteção (v0.15.1)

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

## Regras (v0.13)

`Get-MDRule` lista as 69 regras e o estágio de cada uma. `Set-MDRule` muda o estágio (Ativado, Observar, Desligado) e as máquinas essenciais. `Get-MDRegistro` lê a tela Logs. Explicação completa no LEIAME do Mais Detect, em "Regras".

## Novidades da v0.19

- Regras 59 a 69: Winthor e Oracle, compartilhamentos e impressoras, usuários, coletores e rede. `Get-MDWinthorConfig` e `Set-MDWinthorConfig` mostram e mudam a pasta e o horário de atualização usados pela regra 59.

## Novidades da v0.16

- Regras 52 a 56 (contas e domínio) e 57 e 58 (comportamento da máquina). 54, 55 e 56 só agem em controlador de domínio.
- Reforços `AuditoriaKerberos` e `AuditoriaDiretorio`, aplicados só em controlador de domínio.

## Novidades da v0.15

- Regras 43 a 51 (permanência e ocultação).
- `Get-MDLearningStatus`, `Update-MDRecommendation` e `Set-MDRecommendation`: aprendizado do normal da máquina e sugestões de ajuste. Nada é aplicado sozinho.
- `Invoke-MDPanelWatchdog` religa o motor do Mais Detect quando ele é encerrado ou trava; `Restart-MDPanel` faz isso na hora.

## Monitor em segundo plano: Sentinela (v0.7)

Um único processo sempre ligado (tarefa `\MaisDetect\Protecao sentinela`, SYSTEM, inicia com o Windows e reinicia sozinho se cair). Ela é instalada junto com a proteção (`Install-MDProtection`) e o Mais Detect a religa se ficar sem sinal de vida por mais de 3 minutos.

**Força bruta em tempo real.** Assina os registros do Windows e bloqueia o IP em segundos, com as mesmas regras da política (rajada de 2 falhas em 3 s, ou limite por janela), rede liberada, pausa e limite de bloqueios por minuto:

| Fonte | Registro |
|---|---|
| Logon do Windows (RDP, SMB, WinRM, local) | Security 4625 |
| Kerberos (controlador de domínio) | Security 4771 (senha errada) |
| RDP com NLA (quando o 4625 vem sem IP) | RemoteDesktopServices-RdpCoreTS/Operational 140 |
| SMB | SMBServer/Security 551 (também derruba a sessão SMB do atacante) |
| SSH (OpenSSH do Windows) | OpenSSH/Operational 4, só "Failed password" |
| SQL Server | Application 18456 |

Cada fonte conta separado, porque a mesma tentativa pode aparecer em dois registros. Registro que não existe na máquina (ex.: sem SQL Server) aparece como "não disponível" no painel, e isso é normal. O IP da própria máquina nunca é bloqueado.

**Criptografia em massa (ransomware).** Vigia C:\Users, os outros discos fixos e as pastas compartilhadas (mais `Ransomware.PastasExtras`), ignorando cache e temporários (AppData, Windows, Program Files, .tmp...). Sinais:

* conteúdo cifrado: depois de cada alteração, confere os primeiros 4 KB do arquivo. Documento que perdeu a assinatura do tipo (ex.: .docx que não começa mais com PK) e virou ruído (entropia alta), ou texto (.txt, .csv...) que virou ruído, conta como cifrado;
* renomeação para extensão nova (relatorio.docx → relatorio.docx.lockbit), com o conteúdo conferido pelo tipo original;
* bilhetes de resgate (COMO_RECUPERAR..., HOW_TO_DECRYPT..., README...) em várias pastas;
* arquivos-isca, apagar cópias de sombra (evento 4688) e queda das cópias de sombra (como antes).

Decisão (política `Ransomware`): `CifragemLimite` (6) arquivos cifrados em `CifragemSegundos` (60 s), ou 24 em 10 min, ou 10 extensões novas com 2 cifrados, ou bilhetes em 3 pastas com cifrado. Resposta automática (`RespostaEmCifragem`, ligada): alerta crítico, isolamento do SMB de saída e suspensão do processo que mais grava. Se os arquivos cifrados estão numa pasta compartilhada, o processo está em outro computador: com `BloquearOrigemRede` (ligado) o IP desse computador é bloqueado (mesmo da rede liberada) e a sessão SMB é derrubada. Tudo vai para o diário e pode ser desfeito no painel. Sinal forte sem conteúdo cifrado confirmado (ex.: 20 extensões novas) só gera alerta crítico.

A Sentinela grava o sinal de vida em `C:\ProgramData\MaisDetect\sentinela.json` a cada 15 s (fontes, pastas, contadores, última detecção). O painel, os alertas (e-mail/Telegram/WhatsApp) e a Central leem daí e de `protect-alertas.jsonl`.

Substitui as tarefas antigas "Protecao forca bruta (evento)" (um PowerShell por senha errada, pesado durante ataque) e "Protecao ransomware (vigia)": ao atualizar, elas são removidas sozinhas. A tarefa periódica "Protecao forca bruta" continua como rede de segurança (varredura do histórico, prazos, listas, portas) e religa a Sentinela.

**Teste:** rode `Testar-Sentinela.cmd` (pede administrador). Ele mostra a situação, erra a senha 3 vezes contra a própria máquina (a Sentinela conta e não bloqueia), bloqueia e desbloqueia o IP de teste 203.0.113.250, e, se você aceitar, simula criptografia de 12 documentos numa pasta de teste: a Sentinela deve isolar a máquina e o script oferece desfazer.

## Descobrir IPs (v0.7.1)

`Get-MDConnectedIp [-Dias 7]` (só leitura) junta conexões TCP abertas (entrada; saída só para rede local), logons 4624 tipo 3/10 com IP, RDP aceito (1149), gateway e DNS, e marca falhas 4625 das últimas 24 h e IPs já bloqueados. Devolve `Lista` com Situacao Recomendado/Neutro/Suspeito, usada pelo botão do painel.

## Novidades da v0.5

### Listas de atacantes (bloqueio preventivo)
- Usa a **Spamhaus DROP** (IPv4 e IPv6): redes sequestradas ou controladas por criminosos. O uso é livre, inclusive comercial, com duas condições: dar crédito à Spamhaus (o painel mostra a fonte e a cópia baixada guarda o aviso de copyright) e **não usar o nome Spamhaus em material de venda**. A Spamhaus pode revogar o uso.
- A lista é baixada no máximo 1 vez por dia, pela tarefa periódica. As regras de firewall bloqueiam entrada e saída e são trocadas sem deixar intervalo desprotegido. Se o download falhar, as regras anteriores continuam valendo.
- Nunca bloqueia a lista liberada do cliente nem redes locais ou reservadas.
- Desde a 0.12.0 há outras listas prontas (`Catalogo` em `Get-MDThreatListStatus`): `atacantes-mais-dados` (só entrada, porque tem faixas grandes de provedores), `abuseipdb` (7 dias, reunida por borestad/blocklist-abuseipdb) e `ipsum` (3 ou mais listas). Acima de 10.000 entradas a lista não vira regra: a Sentinela confere cada tentativa (4625, 4771, RDP 131/140, SMB, SSH, SQL) e bloqueia o IP na primeira.
- `Reputacao` na política: consulta o AbuseIPDB e o VirusTotal para IP de fora que errou a senha. Chaves: `Set-MDBlockingConfig -AbuseIPDBChave ... -VirusTotalChave ...` ou o padrão no topo do `.psm1` (**vazio no GitHub**). A API gratuita do VirusTotal não é para uso em produto comercial.
- Dá para acrescentar listas próprias (`FontesPersonalizadas`, só https, um IP/CIDR por linha). A licença dessas listas fica por sua conta.
- Comandos: `Update-MDThreatList -Forcar` e `Get-MDThreatListStatus`.

### Ransomware
- **Arquivos-isca** `!MaisDetect-nao-apagar.docx/.xlsx` nas pastas Documentos. Ninguém deveria mexer neles; se forem alterados, renomeados ou apagados, a resposta é imediata.
- **Apagar cópias de sombra ou backup** (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit recoveryenabled no`), detectado pelo evento 4688 com linha de comando, que a instalação liga.
- **Cópias de sombra sumindo** (de 2 ou mais para 0).
- **Renomeação em massa** em C:\Users (padrão: 100 arquivos em 10 s). Por padrão **só alerta**, porque pode ser o próprio usuário.
- **Resposta**, toda reversível com `Undo-MDAction`: alerta crítico, bloqueio de SMB de saída (445/139, protege as pastas da rede) e **suspensão** (pausa) do processo suspeito. Com sinal confirmado (criptografia em massa ou apagar todas as cópias de sombra), o programa sem assinatura é fechado e excluído; veja "Remoção automática". Processos essenciais do Windows nunca são suspensos.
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
| `Set-MDBlockingConfig [-ListasAtivas $true] [-ListasProntas 'abuseipdb','ipsum'] [-FontesPersonalizadas @(@{Nome='x';Url='https://...'})] [-IntervaloPersonalizadasHoras 6] [-LimiteFalhas] [-JanelaMinutos] [-DuracaoBloqueioHoras 0]` | Muda listas e força bruta sem reinstalar (0 h = bloqueio permanente) |
| `Stop-MDBlocking` / `Start-MDBlocking` | Pausa/retoma os bloqueios de IP e listas (desabilita as regras; força bruta só registra). Portas fechadas, correções e ransomware continuam |

**Emergência:** `Desinstalar-Protect-Emergencia.cmd` (dois cliques) remove as tarefas e desbloqueia todos os IPs, mesmo sem o painel. Também desliga "Manter a proteção sempre ativa" no `config.json` do Mais Detect, para ele não reinstalar a proteção sozinho; religue pela aba Bloqueio.

## Remoção automática de ransomware e mineradores (Detect 0.14 / Protect 0.9)

Com a proteção instalada, programa confirmado como minerador ou ransomware é **fechado e excluído na hora, sem perguntar**, junto com o serviço, a tarefa agendada e a entrada de inicialização que o religam. Cada remoção gera um alerta crítico e aparece na aba Proteção, em **Removidos automaticamente**.

**O que conta como confirmado**

- Minerador: nome conhecido (mais de 80), texto de minerador dentro do arquivo, qualquer que seja a CPU (pega XMRig com nome trocado), linha de comando de pool, ou programa com nome do Windows (svchost, explorer...) rodando fora da pasta do Windows com CPU alta. Serviços e tarefas de mineração são achados mesmo parados (a cada 30 min).
- Ransomware: programa sem assinatura digital que grava no disco durante uma criptografia em massa ou que mandou apagar todas as cópias de sombra, rodando de pasta de usuário/temporária ou recém-chegado à máquina.
- Criptografia em massa: além do conteúdo cifrado, agora bastam 3 arquivos renomeados para uma das 868 extensões conhecidas (`contrato.docx.akira`, `.lockbit`, `.play`, `.medusa`...) ou com o e-mail do criminoso no nome.

**O que nunca é excluído**

- Os **documentos cifrados**. Sem eles não há como recuperar os dados. Uma busca diária (até 4 min) avisa se já existem no disco.
- Programa da pasta do Windows, com assinatura digital válida, interpretador (PowerShell, Python, Java...), banco de dados ou navegador. Quando a suspeita recai sobre eles, o processo é fechado ou suspenso e vem o alerta.

**Engano:** uma cópia embaralhada, que não executa, fica em `C:\ProgramData\MaisDetect\quarentena` por 30 dias. O botão **Restaurar** devolve o arquivo, e ele não é removido de novo. Serviço restaurado volta como manual.

Política `Remocao` (em `policy.json`): `Ativo`, `GuardarCopiaDias` (30; 0 = apaga de vez, sem cópia) e `Excecoes` (nome ou caminho que nunca é removido). Quem usa minerador de propósito deve colocar o programa em `Mineracao.ProcessosPermitidos`.

Fontes das listas (22/12/2026): [MISP galaxy](https://github.com/MISP/misp-galaxy), [mthcht/awesome-lists](https://github.com/mthcht/awesome-lists) (licença MIT) e [noransom.net](https://noransom.net/en/ransomware/extensions/); mineradores: [Elastic](https://www.elastic.co/security-labs/fake-installers-to-monero) e [Trellix](https://www.trellix.com/blogs/research/technical-deep-dive-the-monero-mining-campaign/).

## Mineração de criptomoeda (v0.8)

A Sentinela também vigia mineração escondida (cryptojacking). Ela confere cada processo novo (evento 4688) e, a cada minuto, os processos em execução.

- **Sinal forte:** programa de mineração conhecido (xmrig, nbminer, t-rex, lolminer...), linha de comando de pool (`stratum+tcp://`, `--donate-level`, `-a rx/0`...) conexão a pool conhecido (pelo DNS, em qualquer porta), ou porta de pool com CPU acima de 30% por 2 minutos. Nesse caso fecha e exclui o programa e bloqueia o pool no firewall; suspeita só pela porta, em programa instalado normalmente, apenas suspende.
- **Sinal fraco:** só conexão a porta de pool, ou CPU acima de 30% por 10 minutos em pasta de usuário ou temporária, programa sem assinatura com CPU alta e internet, ou CPU ocupada que nenhum programa visível explica (possível programa escondido). Nesse caso só alerta, no máximo uma vez a cada 6 h.

Tudo pode ser desfeito na aba Proteção, em "Mineração". Política `Mineracao`: `Ativo`, `SuspenderProcesso`, `BloquearPool`, `CpuLimite`, `CpuMinutos` e `ProcessosPermitidos` (programas que podem usar muita CPU, como render ou compilação). Para desligar: desmarque no painel, ou use `Install-MDProtection -SemMineracao`. Para testar: o `Testar-Sentinela.cmd` roda uma cópia do ping.exe chamada xmrig.exe.

**Bloqueios de IP agrupados:** os IPs bloqueados por força bruta ficam em poucas regras de firewall (`Mais Detect: bloqueio de IPs (força bruta) N`, até 500 IPs cada), e não mais uma regra por IP. Num ataque com centenas de IPs, criar uma regra por IP deixava o firewall do Windows e o log de eventos em 100% de CPU. A Sentinela junta os bloqueios novos e atualiza o firewall no máximo a cada 10 s; desbloquear e o vencimento só tiram o IP da regra. Bloqueios de versões antigas são convertidos na instalação. A rodada periódica de força bruta não relê o log quando a Sentinela está rodando, e a tarefa antiga "Protecao forca bruta (evento)" é removida se tiver sobrado.

**Componente nativo e modo reserva:** a parte em C# da Sentinela é compilada uma vez só, na instalação (pelo painel), para `C:\ProgramData\MaisDetect\nativo\MaisDetect.Nativo.<hash>.dll`. A tarefa só carrega essa DLL, sem chamar o compilador (csc.exe), que alguns antivírus seguram (ex.: Trellix). Se não houver DLL e o compilador não responder em 90 s, a Sentinela roda no **modo reserva** (só PowerShell), com a mesma proteção. O painel mostra o modo. Se ela travar, um cão de guarda interno encerra o processo após 5 min sem sinal e grava no `auto.log` em que etapa travou; o Mais Detect e a tarefa religam.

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

1. **PowerShell 3.0+** (já vem no Windows Server 2012; o 2012 R2 traz o 4.0 e o Windows 10/11 e Server 2016+ trazem o 5.1). Sem instalar nada.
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
