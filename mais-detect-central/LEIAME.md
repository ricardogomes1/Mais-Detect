# Mais Detect Central v0.1

Uma ferramenta **Mais Dados**.

Painel único com **todos os clientes e todas as máquinas**. Cada máquina com o Mais Detect envia o resultado para o seu servidor central, e você vê, numa tela só: pontuação, críticos, alertas, última coleta, máquinas que pararam de coletar, proteção instalada e IPs bloqueados. Também gera o **relatório mensal em PDF por cliente**, com a evolução da pontuação.

## Por que essa tecnologia

- **PowerShell 5.1 puro, igual ao resto do Mais Detect.** Roda em qualquer Windows 10/11 ou Server 2016+, sem instalar Python, Node, banco de dados ou IIS. Você mantém uma linguagem só.
- **Dados em arquivos JSON** em `C:\ProgramData\MaisDetectCentral`. Backup é copiar a pasta.
- **HTTPS e acesso pela internet com o Cloudflare Tunnel (grátis).** O servidor só escuta em `localhost`, e o túnel publica um endereço `https://central.suaempresa.com.br` sem abrir porta no roteador, sem IP fixo e sem comprar certificado.
- **PDF com o Microsoft Edge,** que já vem no Windows (modo headless), sem biblioteca extra.

Onde hospedar: o PC ou servidor do seu escritório que fica ligado já serve. Se preferir algo fora do escritório, uma VPS Windows pequena (2 GB de RAM) também serve. Para algumas centenas de máquinas isso é suficiente. Se crescer muito além disso, dá para migrar o mesmo formato de dados para um servidor mais robusto.

## Arquivos

| Arquivo | Onde roda | O que faz |
|---|---|---|
| `Iniciar-Central.cmd` | servidor | Roda o central nesta janela (para testar). Pede a senha do painel na primeira vez. |
| `Instalar-Central.cmd` | servidor | Instala para rodar sempre em segundo plano (tarefa agendada SYSTEM) e cria o atalho "Mais Detect Central". |
| `Desinstalar-Central.cmd` | servidor | Remove a tarefa. Os dados ficam. |
| `agente\Configurar-Envio.cmd` | cada máquina do cliente | Configura o envio para o central com o token do cliente (tarefa a cada 5 min). |
| `agente\Remover-Envio.cmd` | cada máquina do cliente | Para de enviar. |

## Passo a passo

### 1. No servidor central

1. Copie a pasta `mais-detect-central` para o servidor e rode **`Instalar-Central.cmd`**. Ele pede permissão de administrador e a senha do painel (mínimo 10 caracteres).
2. Abra `http://localhost:8800` (atalho na Área de Trabalho) e entre com a senha.
3. Clique em **Novo cliente**, informe o nome e **copie o token** (ele aparece uma vez só; se perder, gere outro na página do cliente).

### 2. Publicar com HTTPS (Cloudflare Tunnel)

Precisa de um domínio na Cloudflare (pode ser um que você já tenha; o plano grátis basta).

1. No painel da Cloudflare: **Networking > Tunnels > Create a tunnel**, com o nome `mais-detect-central`.
2. Escolha **Windows** e rode no servidor o comando de instalação que a Cloudflare mostra (ele instala o `cloudflared` como serviço).
3. No túnel, abra a aba **Routes > Add route > Published application**: subdomínio `central`, o seu domínio, e em **Service URL** coloque `http://localhost:8800`.
4. Teste no navegador: `https://central.suaempresa.com.br/saude` deve responder `ok`.

Recomendado: em **Zero Trust > Access**, proteja o caminho `/` com login por e-mail (só você entra no painel) e deixe **liberados** `/api/coleta` e `/saude`, que são os caminhos usados pelas máquinas. O painel já tem senha, e o Access é uma segunda camada.

### 3. Em cada máquina do cliente

O Mais Detect já precisa estar instalado (`Instalar-MaisDetect.cmd`). Copie a pasta `agente` e rode como administrador:

```
Configurar-Envio.cmd https://central.suaempresa.com.br md_TOKEN_DO_CLIENTE
```

O painel mostra esse comando pronto ao criar o cliente. Ele testa o envio na hora, e a máquina aparece no painel. Depois disso, envia a cada 5 minutos (só quando há coleta nova, e pelo menos a cada 30 minutos). Pelo RMM ou GPO, rode o mesmo comando em todas as máquinas do cliente.

Para testar tudo num PC só, sem túnel: rode `Iniciar-Central.cmd`, crie um cliente e configure o envio com `http://localhost:8800` (endereço `http` só é aceito para localhost).

## O painel

- **Visão geral:** totais do parque e uma linha por cliente, ordenada pelos que mais precisam de atenção: críticos, máquinas sem coletar, pontuação.
- **Cliente:** gráfico de 30 dias, máquinas (clique para ver os problemas e como resolver), IPs bloqueados agora, relatório mensal, troca de token e desativação do cliente.
- **Sem coletar:** máquina cuja última verificação tem mais de 60 minutos (ajuste `MinutosSemColeta` no `config.json`). Isso pega tanto máquina desligada quanto o Mais Detect parado.
- **Monitor em segundo plano e alertas da proteção (agente 0.2):** na coluna Proteção aparece "monitor 24h" (ou "monitor parado" em vermelho), e o cliente e a máquina mostram os alertas da proteção das últimas 24 h (força bruta, ransomware). Alerta novo da proteção é enviado na hora, sem esperar a próxima coleta. Atualize o agente nas máquinas copiando o `agente\Enviar-Central.ps1` novo e rodando `Configurar-Envio.cmd` de novo.
- **Remover máquina do painel:** para máquina formatada ou aposentada. O histórico mensal continua.

## Relatório mensal em PDF

- Na página do cliente, escolha o mês e clique em **Baixar PDF** (ou **Ver relatório** para abrir no navegador e imprimir).
- No dia 1 de cada mês, depois das 2h, o central gera sozinho o PDF do mês anterior de cada cliente ativo em `C:\ProgramData\MaisDetectCentral\relatorios\<cliente>\AAAA-MM.pdf`.
- Pela linha de comando: `Servidor-Central.ps1 -GerarRelatorios -Mes 2026-11`.

O relatório traz: pontuação média do início e do fim do mês, gráfico diário, tabela de máquinas (início, fim, média, críticos e alertas), o que foi corrigido no mês, o que ainda está em aberto e os ataques bloqueados pela proteção automática, com um parágrafo de resumo para o cliente.

## Segurança

- **Token por cliente:** a máquina só envia com o token do cliente, e o central grava a coleta no cliente dono do token, ignorando o nome de cliente que vem da máquina. Assim, um cliente não consegue mandar dados como se fosse outro. O central guarda só o hash SHA-256 do token.
- **Na máquina do cliente,** o token fica em `C:\ProgramData\MaisDetect\central-envio.json`, legível só por SYSTEM e Administradores.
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
  relatorios\<id>\AAAA-MM.pdf     relatórios mensais
  central.log
```

`config.json`:

```json
{ "Porta": 8800, "Endereco": "localhost", "MinutosSemColeta": 60, "RelatorioAutomatico": true }
```

`Endereco` = `localhost` é o recomendado (com o túnel). Só troque para `+` se for publicar de outro jeito, e nesse caso coloque HTTPS na frente.

## Suposições desta versão

- Ainda **não foi testado num Windows real**: foi escrito para o PowerShell 5.1 e o visual do painel e do relatório foi conferido no navegador com dados de exemplo.
- O PDF automático usa o Edge rodando como SYSTEM. Se o seu servidor não gerar o PDF por esse caminho, o botão **Ver relatório > Imprimir ou salvar em PDF** funciona sempre.
- As datas das máquinas são convertidas para UTC no agente, e o painel mostra no horário do navegador.
- O histórico começa a contar a partir da instalação do central: o primeiro relatório completo é o do primeiro mês cheio.
- Um processo só atende todos os pedidos, um por vez. Para dezenas de clientes com coletas a cada 5 minutos isso sobra. Gerar um PDF pausa o painel por alguns segundos.
