# Mais Detect Central v0.4.2

Uma ferramenta **Mais Dados**.

Painel único com **todos os clientes e todas as máquinas**. Cada máquina com o Mais Detect envia o resultado para o seu servidor central, e você vê, numa tela só: pontuação, críticos, alertas, última coleta, máquinas que pararam de coletar, proteção instalada e IPs bloqueados. Também gera o **relatório mensal em PDF por cliente**, com a evolução da pontuação.

Novo na 0.4.2:

- No próprio servidor, o painel só abre sem senha para administrador do Windows. Os outros usuários da Área de Trabalho Remota, e programas de outras contas, passam a precisar da senha.
- Uma máquina com internet lenta não segura mais as outras: os envios chegam ao mesmo tempo.
- O arquivo de análise não troca mais o resultado de máquina que já envia pela instalação: o dela aparece com "(análise)" no nome.
- A lista de clientes é gravada de uma vez e tem cópia, para não se perder numa queda de energia.

Novo na 0.4.1:

- **Layout novo,** igual ao da janela do Mais Detect: moldura azul, painéis com título, menu com os clientes (dá para recolher) e tema claro ou escuro no botão do topo. Tema e menu ficam guardados no navegador.
- **No próprio servidor a Central abre sem senha.** Ao abrir `http://localhost:8800` no servidor, você entra direto. Qualquer outro caminho continua pedindo a senha (veja "Senha do painel"). Para atualizar, rode o `Instalar-Central.cmd` do zip novo. Clientes, máquinas, histórico e tokens continuam como estão.
- **Relatório em PDF:** o botão dava erro em servidores com o Edge atual. Agora a Central usa o Google Chrome, se ele estiver instalado.

Novo na 0.4.0: **as máquinas do mesmo cliente se ajudam** (precisa do Mais Detect 0.23.0 nas máquinas). Na página do cliente, em "Entre as máquinas deste cliente", aparecem o IP que atacou uma máquina e foi bloqueado em todas (com o botão **Liberar em todas**), a conta que entrou em várias máquinas em poucos minutos e a máquina que parou de responder. Para atualizar, rode o `Instalar-Central.cmd` do zip novo. Nada muda no envio já configurado nas máquinas.

## Por que essa tecnologia

- **PowerShell puro (3.0 ou mais novo), igual ao resto do Mais Detect.** Roda em qualquer Windows Server 2012 a 2025 ou Windows 10/11, sem instalar Python, Node, banco de dados ou IIS. Você mantém uma linguagem só.
- **Dados em arquivos JSON** em `C:\ProgramData\MaisDetectCentral`. Backup é copiar a pasta.
- **HTTPS direto pelo IP público,** com certificado próprio criado na instalação e conferido pelos clientes de análise (pin SHA-256). Não precisa de domínio, túnel nem programa extra.
- **PDF com o Google Chrome** (modo headless; o Edge só entra se não houver Chrome, e as versões atuais dele não geram PDF em segundo plano), sem biblioteca extra. No Server 2012/2012 R2 instale um deles: o painel não abre no Internet Explorer.

Onde hospedar: o PC ou servidor do seu escritório que fica ligado já serve. Se preferir algo fora do escritório, uma VPS Windows pequena (2 GB de RAM) também serve. Para algumas centenas de máquinas isso é suficiente. Se crescer muito além disso, dá para migrar o mesmo formato de dados para um servidor mais robusto.

## Arquivos

| Arquivo | Onde roda | O que faz |
|---|---|---|
| `Iniciar-Central.cmd` | servidor | Roda o central nesta janela (para testar). Abre sem senha no próprio servidor. |
| `Instalar-Central.cmd` | servidor | Instala para rodar sempre em segundo plano (tarefa agendada SYSTEM) e cria o atalho "Mais Detect Central". |
| `Desinstalar-Central.cmd` | servidor | Remove a tarefa. Os dados ficam. |
| `agente\Configurar-Envio.cmd` | cada máquina do cliente | Configura o envio para o central com o token do cliente (tarefa a cada 5 min). |
| `agente\Remover-Envio.cmd` | cada máquina do cliente | Para de enviar. |

## Passo a passo

### 1. No servidor central

1. Copie a pasta `mais-detect-central` para o servidor e rode **`Instalar-Central.cmd`**. Ele pede permissão de administrador.
2. Abra `http://localhost:8800` (atalho na Área de Trabalho). O painel abre direto, sem senha.
3. Clique em **Novo cliente**, informe o nome e **copie o token** (ele aparece uma vez só; se perder, gere outro na página do cliente).

### 2. Liberar o acesso pelo IP público (HTTPS na porta 8443)

O `Instalar-Central.cmd` já deixa o Central atendendo em **https://IP-PUBLICO:8443**, sem instalar mais nada:

- cria um certificado próprio (autoassinado, 20 anos) e liga ele na porta 8443;
- abre a TCP 8443 de entrada no Firewall do Windows;
- grava no `config.json` a impressão digital (SHA-256) do certificado. Ela vai dentro de cada cliente de análise gerado, e o cliente **confere essa impressão antes de enviar**: se alguém se colocar no meio com outro certificado, nada é enviado.

O que falta fazer à mão, uma vez:

1. **Na nuvem:** libere a TCP 8443 de entrada. Na Oracle Cloud: *Networking > Virtual Cloud Networks > (sua VCN) > Security Lists > Default Security List > Add Ingress Rules*, Source CIDR `0.0.0.0/0` (ou só os IPs dos clientes, se forem fixos), IP Protocol TCP, Destination Port Range `8443`.
2. **Teste de fora:** `https://IP-PUBLICO:8443/saude` deve responder `ok` com a versão da Central (o navegador avisa do certificado próprio; é esperado).

Pela porta 8443 **só entram os resultados** das máquinas (`/api/coleta`), a troca de IPs entre as máquinas do mesmo cliente (`/api/troca`, com o token do envio) e o `/saude`. O painel continua em `http://localhost:8800`, no próprio servidor (entre por RDP). Se quiser o painel também pela internet, ponha `"PainelNaInternet": true` no `config.json` e reinicie o Central (ele tem bloqueio após 5 erros de senha, mas fica exposto). Esse acesso sempre pede a senha: se ela ainda não existir, o `Instalar-Central.cmd` pede para criar uma.

Outra porta: `Instalar-Central.ps1 -PortaHttps 9443`. Sem HTTPS (só para testes locais): `-SemHttps`.

### 3. Baixar o agente de análise e rodar na máquina do cliente

Na tela inicial do painel, em **Baixar agente de análise**, escolha o cliente (ou **+ Novo cliente** e digite o nome) e clique em **Agente Windows** ou **Agente Linux**. O arquivo já vem com o endereço da Central (`UrlPublica`, gravado pelo `Instalar-Central.cmd`: `https://IP-PUBLICO-DA-CENTRAL:8443`) e com o acesso do cliente. Ninguém precisa digitar endereço nem token.

- **Windows** (10, 11, Server 2012 a 2025): copie o `MaisDetect-<cliente>-analise-windows.cmd` para a máquina e dê dois cliques. Ele pede administrador, analisa a máquina e a rede, envia para a Central, mostra o resumo e apaga os arquivos temporários. O Windows pode mostrar o aviso do SmartScreen por ser um arquivo baixado: *Mais informações > Executar assim mesmo*.
- **Linux**, só terminal: `sudo sh MaisDetect-<cliente>-analise-linux.sh`. Oracle Linux 8 e 9 usam o Python que já vem no sistema; no Oracle Linux 7 (só Python 2.7) ele instala o `python3` do repositório só durante a análise e remove no fim. Opções (não obrigatórias): `--faixas 10.0.0.0/24`, `--sem-rede`, `--json arquivo`.

O agente **só lê**: não instala serviço nem tarefa, não liga proteção, não bloqueia IP, não fecha porta e não aplica correção. Na rede, só faz conexões de teste em redes privadas (até 4096 endereços).

Cada arquivo baixado tem um **token próprio**, listado na página do cliente com o botão **Revogar**. As máquinas analisadas aparecem com a etiqueta **só análise** e nunca contam como "sem coletar". Clique na máquina para ver os problemas dela e a análise da rede.

Para gerar os agentes, o Central precisa ser instalado a partir do **MaisDetect.zip completo** (o `Instalar-Central.cmd` copia `mais-detect` e `mais-detect-linux` para `C:\Program Files\MaisDetectCentral\pacote`). Para atualizar, rode o `Instalar-Central.cmd` do zip novo: ele para a Central antiga, copia os arquivos novos e sobe de novo. Outro endereço público: `Instalar-Central.ps1 -UrlPublica https://OUTRO-IP:8443`.

### 3b. Ou configurar o envio à mão

O Mais Detect já precisa estar instalado (`Instalar-MaisDetect.cmd`). Copie a pasta `agente` e rode como administrador:

```
Configurar-Envio.cmd https://central.suaempresa.com.br md_TOKEN_DO_CLIENTE
```

O painel mostra esse comando pronto ao criar o cliente. Ele testa o envio na hora, e a máquina aparece no painel. Depois disso, envia a cada 5 minutos (só quando há coleta nova, e pelo menos a cada 30 minutos). Pelo RMM ou GPO, rode o mesmo comando em todas as máquinas do cliente.

Para testar tudo num PC só: rode `Iniciar-Central.cmd`, crie um cliente e configure o envio com `http://localhost:8800` (endereço `http` só é aceito para localhost).

## Senha do painel

| Como o painel é aberto | Pede senha? |
|---|---|
| No próprio servidor, por `http://localhost:8800`, com um administrador do Windows | Não |
| No próprio servidor, com outro usuário | Sim |
| Pela internet (só existe com `PainelNaInternet`) | Sim, sempre |
| Por túnel ou proxy que aponte para a porta 8800 | Sim, sempre |

O envio das máquinas não mudou: cada uma continua usando o token do cliente.

Para outros usuários do servidor entrarem, um administrador define a senha com `Servidor-Central.ps1 -DefinirSenha`. Para pedir a senha também aos administradores: `Instalar-Central.ps1 -ComSenha`. A escolha fica guardada nas próximas atualizações. Para tirar de novo, ponha `"SenhaNoServidor": false` no `config.json` e reinicie a Central.

## O painel

- **Visão geral:** totais do parque e uma linha por cliente, ordenada pelos que mais precisam de atenção: críticos, máquinas sem coletar, pontuação.
- **Cliente:** gráfico de 30 dias, máquinas (clique para ver os problemas e como resolver), IPs bloqueados agora, relatório mensal, troca de token e desativação do cliente.
- **Sem coletar:** máquina cuja última verificação tem mais de 60 minutos (ajuste `MinutosSemColeta` no `config.json`). Isso pega tanto máquina desligada quanto o Mais Detect parado.
- **Monitor em segundo plano e alertas da proteção (agente 0.2):** na coluna Proteção aparece "monitor 24h" (ou "monitor parado" em vermelho), e o cliente e a máquina mostram os alertas da proteção das últimas 24 h (força bruta, ransomware). Alerta novo da proteção é enviado na hora, sem esperar a próxima coleta. Atualize o agente nas máquinas copiando o `agente\Enviar-Central.ps1` novo e rodando `Configurar-Envio.cmd` de novo.
- **Parou de responder:** máquina com o Mais Detect 0.23.0 que não fala com a Central há mais de 10 minutos (ajuste `MinutosSemResposta` no `config.json`). É mais rápido que o "sem coletar". Outra máquina do mesmo cliente manda o alerta por e-mail ou Telegram, conforme a regra 42 dela.
- **Remover máquina do painel:** para máquina formatada ou aposentada. O histórico mensal continua.

## Máquinas separadas e relatório por máquina

Na página do cliente, cada máquina tem a sua aba no topo (com a pontuação e a etiqueta **nova** nas primeiras 48 h). Clique nela para ver só aquela máquina: problemas, análise da rede e aparelhos encontrados, com os botões **Ver relatório desta máquina** e **Baixar PDF desta máquina** (os PDFs ficam em `C:\ProgramData\MaisDetectCentral\relatorios\<cliente>\maquinas`). **Todas as máquinas** volta para a visão do cliente.

## Rede do cliente (o que cada aparelho respondeu)

Na aba da máquina, "Análise da rede" mostra a faixa analisada, quantos endereços foram verificados e quantos aparelhos responderam (por ping, por portas TCP e por ARP). Em "Aparelhos na rede", clique em cada um para ver as portas e o que cada serviço respondeu (versão do SMB, RDP com ou sem NLA, banner, título da página web...) e as vulnerabilidades encontradas nele. Se ninguém respondeu, aparece um aviso explicando o motivo provável (máquina sozinha, rede de nuvem, firewall isolando as máquinas). Se a análise da rede nem rodou, aparece o motivo (por exemplo, o antivírus bloqueou o compilador do Windows).

## Relatório com a rede inteira

O relatório mensal do cliente tem a seção "Rede do cliente: vulnerabilidades de todas as máquinas encontradas": cada aparelho achado pelas análises (o mais recente de cada IP), com tipo, portas abertas, vulnerabilidades e como resolver. O relatório por máquina traz o mesmo, aparelho por aparelho.

## Excluir resultados

- **Uma ou várias máquinas:** na página do cliente, marque as máquinas na tabela e clique em **Excluir selecionadas**, ou use **Excluir** na linha. Na aba da máquina há **Excluir resultado desta máquina**.
- A confirmação traz a opção **Apagar também do histórico e dos relatórios mensais** (vem marcada). Desmarcada, só some do painel e o histórico do mês continua.
- Se a máquina rodar o agente de novo, ela volta a aparecer.
- **Cliente inteiro:** na caixa "Cliente", **Excluir cliente e todos os resultados**. Pede para digitar o nome do cliente; apaga máquinas, histórico, relatórios e invalida os agentes baixados dele. Não dá para desfazer.

## Relatório mensal em PDF

- Na página do cliente, escolha o mês e clique em **Baixar PDF** (ou **Ver relatório** para abrir no navegador e imprimir).
- No dia 1 de cada mês, depois das 2h, o central gera sozinho o PDF do mês anterior de cada cliente ativo em `C:\ProgramData\MaisDetectCentral\relatorios\<cliente>\AAAA-MM.pdf`.
- Pela linha de comando: `Servidor-Central.ps1 -GerarRelatorios -Mes 2026-11`.

O relatório traz: pontuação média do início e do fim do mês, gráfico diário, tabela de máquinas (início, fim, média, críticos e alertas), o que foi corrigido no mês, o que ainda está em aberto e os ataques bloqueados pela proteção automática, com um parágrafo de resumo para o cliente.

## Segurança

- **Token por cliente:** a máquina só envia com o token do cliente, e o central grava a coleta no cliente dono do token, ignorando o nome de cliente que vem da máquina. Assim, um cliente não consegue mandar dados como se fosse outro. O central guarda só o hash SHA-256 do token.
- **Na máquina do cliente,** o token fica em `C:\ProgramData\MaisDetect\central-envio.json`, legível só por SYSTEM e Administradores.
- **Troca entre máquinas:** cada máquina só recebe IPs do próprio cliente. A Central recusa redes inteiras e endereços das próprias máquinas, aceita até 50 IPs por hora de cada máquina e 100 por cliente, e o token dos agentes de análise baixados não vale para isso. Quem tiver o token do envio consegue mandar bloquear IPs nas máquinas daquele cliente: se vazar, gere outro.
- **Painel:** senha com PBKDF2 (150 mil iterações), sessão em cookie HttpOnly e SameSite=Strict de 12 h, bloqueio de 15 minutos após 5 senhas erradas do mesmo IP, e proteção contra CSRF.
- **O agente não envia** `alertas.json` (segredos de alertas) nem `journal.json` inteiro: só o `estado.json` e os bloqueios de IP ativos.
- A pasta de dados do central fica acessível só para SYSTEM e Administradores.

## Dados

```
C:\ProgramData\MaisDetectCentral\
  config.json                     porta, senha (hash), MinutosSemColeta, RelatorioAutomatico
  clientes.json                   clientes e hash dos tokens
  clientes\<id>\maquinas\         última coleta de cada máquina (.json) e o resumo (.resumo.json)
  clientes\<id>\historico-AAAA-MM.jsonl   pontos de pontuação (quando muda, ou a cada 6 h)
  clientes\<id>\bloqueios.json    registro dos IPs bloqueados
  clientes\<id>\troca.json        IPs passados entre as máquinas, avisos e último contato
  relatorios\<id>\AAAA-MM.pdf     relatórios mensais
  central.log
```

`config.json`:

```json
{ "Porta": 8800, "Endereco": "localhost", "MinutosSemColeta": 60, "RelatorioAutomatico": true }
```

`Endereco` = `localhost` é o recomendado: o painel e a porta 8800 (http) ficam só no servidor, e a internet entra só pela porta HTTPS (8443).

## Suposições desta versão

- Ainda **não foi testado num Windows real**: foi escrito para o PowerShell 5.1 e o visual do painel e do relatório foi conferido no navegador com dados de exemplo.
- O PDF automático precisa do Google Chrome no servidor: as versões atuais do Edge não rodam em segundo plano como SYSTEM. Sem o Chrome, use **Ver relatório > Imprimir ou salvar em PDF**, que funciona sempre.
- As datas das máquinas são convertidas para UTC no agente, e o painel mostra no horário do navegador.
- O histórico começa a contar a partir da instalação do central: o primeiro relatório completo é o do primeiro mês cheio.
- Um processo só atende todos os pedidos, um por vez. Para dezenas de clientes com coletas a cada 5 minutos isso sobra. Gerar um PDF pausa o painel por alguns segundos.
