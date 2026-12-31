# Mais Detect v0.37.0: regras novas contra minerador, vírus e ransomware

Uma ferramenta **Mais Dados**.

Monitor de vulnerabilidades para Windows, em PowerShell puro (nada para instalar). Ele fica rodando, verifica a máquina de tempos em tempos e mostra um **painel ao vivo em janela própria**, sem depender de navegador (o painel no navegador, em `http://localhost:8787`, continua como segunda opção). Ele só muda alguma coisa na máquina quando você aplica uma correção pelo painel, e toda correção pode ser desfeita.

Novo na 0.37.0, segunda parte da lista aprovada (16 regras e 4 recursos). As regras vêm em Observar, menos a 87:

- **Vigia de arquivos maior:** as pastas soltas na raiz do disco do Windows (`C:\Dados`, `C:\inetpub`, a pasta do sistema) agora também são vigiadas contra criptografia. Antes, no C:, só `C:\Users` e as compartilhadas eram. Pasta, disco ou compartilhamento novo entra em até 10 minutos.
- **Ransomware:** programa relendo e regravando muitos arquivos (84), criptografia lenta, conferida numa amostra de documentos 6 vezes por dia (85), antivírus isolado pelo firewall ou congelado (86), programa novo nas pastas que todas as máquinas executam (87, em Ativado), dados compactados com senha (88) e máquinas virtuais do Hyper-V desligadas em sequência (89).
- **Mineração:** Windows Update derrubado junto (92), CPU constante com uma conexão fixa por 1 hora (93) e placa de vídeo minerando (94, só onde o Windows informa o uso da placa).
- **Vírus e invasão:** serviço que já existia trocado (101), código escondido no registro (102), DLL trocada ao lado de programa bom (103), conteúdo malicioso no PowerShell (104, precisa do PowerShell 5), acesso remoto liberado escondido (105), conta criada e feita administradora (106) e programa nunca visto no servidor (107, começa 14 dias depois de instalar).
- **Exame da memória (114):** uma vez por dia, às 2 h ou na hora escolhida na tela Regras, e também quando um programa levanta suspeita. Só pausa programa sem assinatura com família confirmada; dentro de programa assinado, avisa. Precisa de Windows de 64 bits.
- **Vacina entre as máquinas (115):** o arquivo retirado com certeza de uma máquina é procurado e impedido nas outras do mesmo cliente, sempre com cópia e Desfazer. Restaurar na máquina de origem tira o arquivo da lista. Precisa da Central 0.5.0.
- **Listas atualizadas sozinhas (116):** famílias de malware, drivers perigosos e extensões de ransomware, toda semana, direto do GitHub (codeload.github.com). Só troca se tudo baixar, compilar e não acusar nenhum programa do Windows. A lista de endereços de mineração continua vindo com cada versão.
- **Proteções extras do Defender (117):** só onde ele é o antivírus ativo. Bloqueia roubo de senha, driver perigoso, reinício em modo de segurança, script que abre programa baixado e programa vindo de e-mail; a proteção avançada contra ransomware só registra, porque pode barrar programa pouco conhecido. O que o administrador ou a política já escolheu não muda. Sai na desinstalação.

Novo na 0.36.0, primeira parte da lista aprovada (11 regras e 8 recursos):

- **Ransomware:** driver perigoso (81), programa feito para derrubar o antivírus (82) e banco ou backup mexido por programa estranho (83, em Observar).
- **Mineração:** minerador dentro do PowerShell (90) e programa que some quando você abre o Gerenciador de Tarefas (91).
- **Vírus e invasão:** programa do Windows com nome trocado (95), processo do Windows falso (96), programa disfarçado de documento ou imagem (97), tarefa agendada invisível (98), outros esconderijos de inicialização (99, em Observar) e reconhecimento antes do ataque (100).
- **Pontuação de sinais (108):** soma sinais fracos do mesmo programa e pausa quem passar de 6 pontos. Nos 7 primeiros dias só mostra os pontos. Programa com assinatura válida nunca pontua, e o do Winthor só recebe aviso.
- **Modo reforçado:** por 24 horas, as regras em Observar passam a agir. Liga sozinho depois que uma infecção confirmada é retirada, ou pelo botão na tela Regras. A regra 22 fica de fora. Desligado à mão, não volta sozinho por 6 horas.
- **Iscas em todos os discos e compartilhamentos (109):** dois arquivos escondidos em cada um, `!maisdetect-nao-apagar.docx` e `zzz-maisdetect-nao-apagar.xlsx`. Quem apaga só gera aviso; quem altera ou renomeia é tratado como ransomware.
- **YARA em todo programa novo (110)**, e não só nos sites. Os arquivos que chegam às pastas comuns e os programas que abrem entram na fila.
- **Impedir execução em mais pastas (111):** subpastas de Público, PerfLogs e pastas de upload dos sites. Pasta que já tem programa fica de fora e aparece na tela Regras. Desligar a regra devolve a permissão. Atenção: programa movido de Público para outra pasta do mesmo disco pode levar o bloqueio junto; copiar em vez de mover evita isso.
- **Endereços de mineração bloqueados (112)** pela tabela de nomes do Windows. Se a política do domínio tiver a própria tabela, o Windows usa só a dela, e a tela Regras avisa.
- **Cópias de sombra automáticas (113):** uma a cada 4 horas por disco NTFS com mais de 15% livre, guardando 12 (2 dias). Não substitui backup: um ransomware com acesso de administrador tenta apagar essas cópias, e a regra 26 vigia isso. Ao desinstalar, elas ficam.
- **Teste inofensivo maior:** também simula ataques para as regras novas e confere se os recursos estão de fato no Windows.

Corrigido: a regra 16 não reconhecia ferramenta de roubo de senha só pelo nome do arquivo (pela linha de comando ela já pegava).

Na 0.35.6: errar a senha 5 vezes trava por 1 minuto só a conta do Windows que errou, e o aviso diz qual foi. Antes, um programa errando de propósito travava também quem administra a máquina. Ao atualizar com a janela antiga aberta, a nova agora abre (a antiga impedia, e o instalador caía no navegador). A máquina ligada ao SOC pelo endereço mostra sempre o código de conferência, igual ao da ficha dela no SOC. A regra 77 pausa e avisa uma vez só por ataque, e o texto da regra 76 não sai mais com asteriscos no lugar da explicação. A regra 78 acha quem recria a ameaça também pelo que está dentro do script que está rodando ou agendado, e diz qual conta gravou o arquivo. Conferida em Windows Server 2022 e 2025 com IIS, da atualização por cima até a desinstalação.

Na 0.35.5: todo pedido de senha ganhou "Mostrar a senha" e aviso de Caps Lock e Num Lock; a senha colada com espaço ou caractere invisível é aceita; a tela separa senha errada de falta de resposta; depois de 5 erros seguidos ela conta os segundos e, na tela de abrir, tenta de novo sozinha. Corrigido: com a máquina lenta, a janela podia voltar ao pedido de senha logo depois de a senha certa ser aceita. Os dois desinstaladores aceitam 5 tentativas e, depois de um erro, podem mostrar o que é digitado.

Na 0.35.4: com a "Senha para abrir" desligada, toda mudança feita pela tela pede a senha: fechar portas, aplicar correções, bloquear IP, usar a Limpeza, mudar alertas, regras e o resto. Antes, uma parte delas não pedia. Olhar, verificar, procurar IPs, analisar a rede e testar continuam livres. As ações pedidas pelo SOC não passam pela tela e seguem como eram.

Na 0.35.3: ao atualizar por cima, a pasta de dados perde de fato o acesso de contas comuns deixado por versões antigas, e a instalação avisa se sobrar algum.

Na 0.35.2: o próprio Mais Detect ficou mais difícil de enganar. Ele só se reconhece pela pasta instalada, não mexe em pasta temporária trocada por atalho, e na pasta do site só aceita assinatura válida e liberação pelo caminho inteiro. A pasta de dados passou a ser só de administradores, script inchado e web shell grande são lidos, e o bloqueio de endereços do invasor poupa SOC, Central, DNS e o que um programa assinado está usando, com prazo de 30 dias. A janela confere se o painel é o Mais Detect de verdade antes de enviar a senha.

Na 0.35.1: serviço, tarefa e gatilho que ligavam a ameaça (regras 72, 78 e 79) ficam desligados em vez de excluídos, e o Desfazer devolve como estavam; os de programa assinado só são citados no aviso. A instalação com muitos IPs bloqueados mostra o andamento e não é mais dada como presa, e duas instalações não rodam ao mesmo tempo.

Novo na 0.35.0: **ameaça que volta** (regra 78: reconhece o arquivo retirado mesmo com outro nome na mesma pasta, retira de novo com cópia, pausa o programa que o recria e tira a tarefa, o serviço ou a chave que o traz; confere outra vez depois de reiniciar), **rastro da infecção** (regra 79: procura o que foi criado até 10 minutos antes ou depois; vai para a quarentena só o que tem outra prova, o resto é citado para conferir) e **famílias conhecidas no servidor web** (regra 80: arquivos novos dos sites e das pastas temporárias do IIS passam pelas assinaturas YARA da Limpeza). A regra 75 confere a assinatura de todos os módulos do IIS e avisa módulo novo. Tudo que essas regras tiram tem Desfazer.

Na 0.34.2: salvar a proteção logo depois de atualizar não dá mais erro (o pedido entra na fila), a tela mostra a etapa da instalação, e instalação presa é solta e refeita sozinha. A proteção antiga só para quando a nova está pronta. O painel roda com prioridade acima do normal, para responder mesmo com a CPU ocupada, o Mais Detect nunca pausa a si mesmo, e a infecção do site é retirada antes de instalar.

Na 0.34.1: sem conseguir guardar cópia (disco cheio), a quarentena da regra 72 e do web shell não tira o arquivo, só fecha o programa e avisa; pasta lotada de propósito não esconde mais a infecção.

Novo na 0.34.0: **entrada anônima, sem senha** (regra 76: bloqueia o IP de fora e volta o Windows ao padrão seguro, com Desfazer) e **preparação de ransomware** (regra 77: banco, backup e antivírus parados em sequência, permissão total no disco, backups apagados em massa). A exclusão definitiva vale só na pasta temporária do pool do site; nos outros lugares o arquivo vai para a quarentena, com cópia.

Na 0.33.0: **programas não rodam mais nas pastas temporárias do IIS** (regra 74; desligar a regra devolve a permissão). A regra 75 aponta a porta de entrada: pasta de upload que executa código, pool com conta do sistema, chave fixa no web.config, módulo estranho e tentativas por ViewState. A exclusão definitiva passou a olhar outros esconderijos, e o web shell disfarçado é avisado.

Na 0.32.0: **web shell certeiro (arquivo pequeno que só executa o que recebe) vai para a quarentena**, os endereços que o invasor usa têm a saída bloqueada no firewall, e o aviso mostra as chamadas ao site logo antes do primeiro arquivo.

Na 0.31.0: **a infecção confirmada nas pastas temporárias do servidor web é apagada de vez, sem cópia** (regra 72: processos, scripts, programas e o que os religa). A regra 73 pausa o LockBit quando ele é aberto. Arquivo de site continua só com aviso. Os processos voltaram a aparecer como Windows PowerShell no Gerenciador de Tarefas: o programa com nome próprio foi barrado num servidor e nada abria.

Na 0.30.0: **invasão pelo IIS.** Feito depois de um caso real em que o invasor rodou um minerador a partir da pasta temporária do DefaultAppPool. A regra 70 pausa programa sem assinatura e script soltos por servidor web numa pasta temporária. A regra 71 lê os arquivos dos sites do IIS e avisa quando acha web shell (nunca apaga arquivo do site). O vigia de mineração agora remove (com cópia em quarentena) programa sem assinatura deixado pelo servidor do site que esteja usando CPU, mesmo sem reconhecer o minerador. As duas regras vêm em Ativado. Se um sistema seu fizer isso de propósito, coloque a 70 em Observar na tela Regras ou libere pela tela Recomendações.

Na 0.29.1: **a regra 65 (impressão usada para invadir) não avisa mais quando uma impressora ou driver é instalado.** Ela agora só olha o serviço de impressão abrindo programa e vem em Ativado.

Na 0.29.0: **11 regras novas (59 a 69) para o ambiente com Winthor, Oracle, servidor de Terminal, compartilhamentos, impressoras e coletores.** Só a 60 (ataque ao Oracle) e a 66 (programa rodando de pendrive ou da pasta temporária) vêm em Ativado; as outras vêm em Observar. Na tela Regras há um campo novo para a pasta e o horário de atualização do Winthor.

Na 0.28.0: **ações pedidas pelo SOC.** A equipe pode, pelo Mais Detect SOC 0.2.0, isolar a máquina da rede, encerrar programa, excluir aplicativo, derrubar sessão, analisar, limpar, bloquear IP, desativar conta, mudar regra e reiniciar. Vem ligado nas máquinas que já falam com o SOC; para recusar, desmarque "Aceitar ações pedidas pelo SOC" na aba Sistema. Também corrigido: **a aba Limpeza não rodava desde a 0.25.2** ("A análise parou antes do fim"); a análise e a limpeza voltaram a funcionar.

Na 0.27.1: **ligar ao SOC pela aba Sistema.** Basta digitar o endereço do servidor do SOC. A máquina entra sozinha, no cliente com o nome dado na instalação.

Na 0.27.0: **envio ao Mais Detect SOC.** A máquina ligada ao SOC manda para lá as ações, os alertas, os logs e a situação dela. Sem ligar, nada muda e nada é enviado. Veja "Mais Detect SOC".

Na 0.26.0: **7 regras novas (52 a 58), que comparam o que acontece com o normal da máquina.** Login fora do costume, conta parada que volta a entrar, programa novo na internet e programa que chama o mesmo endereço em intervalos regulares. No controlador de domínio: roubo de senhas de serviço (Kerberoasting), cópia das senhas do domínio (DCSync) e política de grupo alterada. Só a 55 vem em Ativado; as outras começam em Observar. Nenhuma delas bloqueia ou pausa nada: só avisam. **As três do domínio ainda não foram testadas num domínio de verdade.** Também corrigido: no Windows Server 2025, ligar duas auditorias do Windows no mesmo segundo podia falhar, e desfazer uma delas mexia nas outras.

Na 0.25.3: **o painel no navegador ganhou o mesmo layout da janela.** Moldura azul, painéis com título, menu que pode ser recolhido e tema claro ou escuro no botão do topo (as duas escolhas ficam guardadas). Todas as telas e botões continuam os mesmos.

Na 0.25.2: **o Mais Detect aparece com o próprio nome no Gerenciador de Tarefas.** Veja "No Gerenciador de Tarefas".

Na 0.25.1: **a opção da senha para abrir vale na hora.** Com o Mais Detect ocupado numa verificação, o pedido ficava na fila e a chave voltava a aparecer ligada. A janela abre maior, e a **Visão geral** já mostra Saúde da máquina, Últimos eventos e IPs bloqueados na abertura, em qualquer tamanho de tela.

Novo na 0.25.0:

- **Senha para abrir.** A janela e o painel no navegador pedem senha, a mesma da desinstalação. Tudo o que já pedia essa senha continua pedindo. Dá para desligar só a senha de abertura em cada máquina, na aba Sistema. Veja "Senha para abrir".
- **O Mais Detect se levanta sozinho.** Se um vírus ou o antivírus encerrar o programa, ou se ele travar, um vigia o religa. A tela de senha espera e entra sozinha. Veja "Se o Mais Detect parar".
- **9 regras novas (43 a 51)** contra quem tenta ficar na máquina ou se esconder: inicialização, tarefas, WMI, tela de login, acesso remoto novo, exclusão no antivírus, programas do Windows usados por vírus, documento que abre o prompt e registro de eventos parado.
- **Recomendações.** O Mais Detect aprende o normal de cada máquina por 14 dias e sugere ajustes nas regras. Nada muda sem você aplicar.
- **Implantação em rede.** No controlador de domínio, instala o Mais Detect nas outras máquinas do domínio. **Ainda não testada num domínio de verdade: comece por um grupo piloto.**
- **O instalador pergunta "Ligar todos os módulos?"** quando instala por cima e encontra algum desligado. Rede liberada, máquinas essenciais e estágios das regras são mantidos nos dois casos.

Na 0.24.0: **layout novo na janela.** Moldura azul da Mais Dados, folha arredondada, painéis com título e um menu que pode ser recolhido (a escolha fica guardada). A Visão geral ganhou o gráfico de achados por situação, os últimos eventos, os IPs bloqueados e o valor de cada ponto do gráfico ao passar o mouse. As 15 telas têm os mesmos dados e botões de antes, no tema claro e no escuro. O painel no navegador e o PDF não mudaram.

Na 0.23.0: **11 regras para ambientes de cloud com várias máquinas.** Roubo das credenciais da máquina na cloud, leitura de chaves, agente de cloud ou de backup parado, porta de administração aberta para a internet, invasão pelo site, PowerShell escondido, login certo depois de várias senhas erradas e envio grande de dados. Com a Central, as máquinas do mesmo cliente se ajudam: o IP que ataca uma é bloqueado em todas, e há aviso quando a mesma conta entra em várias máquinas ou quando uma máquina para de responder. São as regras 32 a 42, em "Regras".

Na 0.22.0: **menu Regras, tela Logs e falso positivo.** As 31 regras de detecção ficam numa tela só, cada uma em Ativado, Observar ou Desligado. As novas cobrem os ataques mais comuns do MITRE ATT&CK: máquina da rede interna testando senhas, execução remota, pivô, roubo de senhas e defesas desligadas. A tela Logs guarda 90 dias de tudo o que foi visto e feito. Veja "Regras", "Logs" e "Falso positivo". As telas agora são 15.

Na 0.21.0: **bloqueio por má reputação, já na primeira tentativa.** A aba Bloqueio traz listas prontas ligadas: a lista de atacantes da Mais Dados, AbuseIPDB, IPsum e a de redes sequestradas. Lista com até 10 mil redes vira regra de firewall (o IP nem chega na máquina); lista maior fica na memória do monitor, e o IP é bloqueado quando abre a tela da Área de Trabalho Remota ou erra a primeira senha. IP de fora que erra a senha e não está em nenhuma lista é consultado no AbuseIPDB (bloqueia com nota 80 ou mais) e no VirusTotal (5 ou mais antivírus acusando). As consultas dividem o limite diário das contas entre todas as máquinas com a mesma chave; quando acaba, as listas continuam valendo. IP que acessa de fora e é confiável deve estar na rede liberada.

Na 0.20.5: **"Descobrir IPs" bem mais rápido.** As leituras (conexões, logons, área de trabalho remota e senhas erradas) correm ao mesmo tempo, sem montar o texto de cada evento, e a busca não espera o monitor terminar outra tarefa. A leitura dos registros para em 8 segundos: se o registro do Windows for grande demais, a lista vem com os mais recentes e um aviso diz até que dia ela leu.

Na 0.20.3: **o painel responde mesmo durante uma consulta demorada.** Em servidores maiores, uma consulta longa fazia a janela dizer que o Mais Detect estava parado. Agora a janela mostra "ocupado" com o nome da tarefa, as consultas pesadas rodam à parte e o que passar de 10 segundos fica registrado como `[Demora]` em `C:\ProgramData\MaisDetect\maisdetect.log`.

Na 0.20.2: **visual revisado.** Modo escuro ainda mais claro e botão "Usar tema claro / escuro" no menu da janela (a escolha fica guardada). Campos, listas e botões de ligar redesenhados. Em Alertas, cada canal só mostra os campos quando está ligado. Na instalação da proteção, o identificador é preenchido sozinho pelo nome do cliente.

Na 0.20.1: **modo escuro mais claro**, com mais contraste nos textos, na janela, no painel do navegador e no PDF.

Na 0.20.0: **janela própria, sem navegador.** O atalho "Mais Detect" abre um programa do Windows com as mesmas 13 telas e os mesmos botões do painel, inclusive **Exportar PDF**. Funciona com o navegador quebrado ou sem nenhum navegador instalado, do Server 2012 ao Windows 11, usando só o que já vem no Windows (.NET). Se o Mais Detect parar, a janela avisa e mostra o último resultado. Se a janela não puder abrir, o painel abre no navegador e o motivo fica em `%LOCALAPPDATA%\MaisDetect\janela.log`.

Na 0.19.1: **o instalador confere se o painel abriu.** Ele só termina depois que um navegador carregou a página; se não carregar, tenta outros caminhos, mostra o endereço e deixa a janela aberta. Qualquer falha grava `MaisDetect-erro.txt` na Área de Trabalho. Também avisa quando o zip não foi extraído e funciona a partir de pasta de rede.

Na 0.19.0: **vigia de mineração mais inteligente.** Ele não depende mais da CPU: a cada minuto examina por dentro todo programa em execução fora da pasta do Windows, os que serviços, tarefas, inicializações e gatilhos do WMI ligam, as conexões com pools (pelo nome, em qualquer porta) e processos do Windows usados como esconderijo. O limite de CPU caiu de 70% para 30%. A aba **Proteção** mostra o que foi verificado e quando, quem mais usa a CPU, e tem o botão **Testar com minerador falso**, que comprova o funcionamento na própria máquina.

Na 0.18.1: na aba **Sistema**, em Contas locais, cada usuário tem uma caixinha para **desabilitar** (ou habilitar de novo) a conta. Pede a senha de desinstalação, não apaga nada e não deixa desabilitar o único administrador ativo. Em controlador de domínio fica indisponível.

Na 0.18.0: o painel abre sem senha, e **desinstalar pede senha** (no `Desinstalar-MaisDetect.cmd`, em "Remover proteção" no painel e na desinstalação de emergência). A senha não fica escrita em nenhum arquivo, só o hash. Como qualquer programa da máquina alcança o painel, o que enfraquece a proteção também pede essa senha: parar os bloqueios, desligar "Manter a proteção sempre ativa", mudar a configuração da proteção ou do bloqueio, desfazer correções e restaurar arquivos removidos.

**Autoproteção (0.18.0):** se um vírus ou minerador apagar ou desativar as tarefas, trocar o comando delas, parar o Agendador ou o serviço, ou apagar ou alterar os arquivos do Mais Detect, tudo é refeito e religado sozinho, com alerta crítico. Quatro vigias conferem: a Sentinela (a cada minuto), o painel (2 min), a tarefa periódica (5 min) e o serviço do Windows **Mais Detect Reserva** (5 min). Comando para desligar o Mais Detect, ou para reiniciar em modo de segurança, gera alerta na hora; o programa que mandou é fechado e vai para a quarentena se não tiver assinatura válida e estiver fora das pastas do Windows. Se o antivírus apagar algum arquivo, ele é refeito até 5 vezes por hora: crie a exclusão no antivírus. Limite: quem já tem controle total de administrador e conhece a ferramenta ainda consegue derrubar todos os vigias ao mesmo tempo.

Na 0.17.3: no PowerShell 3.0 e 4.0 a proteção grava seus arquivos sem depender do ConvertTo-Json do Windows; o instalador confere se a versão nova foi copiada e é ela que está respondendo; e uma falha gera o arquivo `MaisDetect-erro.txt` na Área de Trabalho.

Na 0.17.2: corrige o erro "A cadeia de caracteres JSON convertida possui formato inválido" ao instalar a proteção no Windows Server 2012 (PowerShell 3.0).

Na 0.17.1: se o Agendador de Tarefas do Windows estiver parado ou com defeito, a instalação tenta outros caminhos e, em último caso, usa um serviço próprio (**Mais Detect Reserva**). A instalação da proteção não trava mais o painel, um passo secundário que falhe não cancela o resto, e o erro diz em que passo aconteceu (detalhes em `C:\ProgramData\MaisDetect\auto.log`).

Na 0.17.0: roda no Windows Server 2012 e 2012 R2 com o PowerShell que já vem neles (3.0 e 4.0), inclusive o menu Limpeza.

Na 0.16.0: menu **Limpeza**, com a ferramenta LimpaMaquina 2.1 embutida (veja "Limpeza de malware").

Na 0.15.0: alerta de CPU e memória no limite, para achar máquinas com pouco recurso (veja "CPU e memória no limite").

Na 0.14.0: ransomware e mineradores confirmados são fechados e excluídos sozinhos (veja "Remoção automática").

Na 0.10.1: visual renovado com as cores da marca Mais Dados (faixa azul-marinho no topo, abas numa barra só, selos de status mais suaves), no tema claro e no escuro do Windows. Só mudou a aparência.

## Como usar

| Arquivo | O que faz |
|---|---|
| `Executar-MaisDetect.cmd` | Inicia o monitor numa janela e abre o painel. Pede o nome do cliente na primeira vez. Feche a janela para parar. |
| `Instalar-MaisDetect.cmd` | Instala para rodar **sempre em segundo plano**, inclusive após reiniciar (tarefa agendada como SYSTEM). Cria o atalho "Mais Detect" na Área de Trabalho. |
| `Abrir-MaisDetect.cmd` | Abre a janela do painel, igual ao atalho. O Mais Detect precisa estar instalado ou rodando. Não pede administrador. |
| `Desinstalar-MaisDetect.cmd` | Pede a senha de desinstalação e remove a instalação em segundo plano, a proteção automática (tarefas, listas, iscas e IPs bloqueados) e o envio para o Central, se houver. Correções aplicadas e portas fechadas continuam valendo; o histórico fica em `C:\ProgramData\MaisDetect`. |
| `Consolidar.cmd` | Gera um painel geral juntando várias máquinas e clientes. |

Os outros pedem permissão de administrador sozinhos.

## Senha para abrir

A senha é a mesma da desinstalação e não fica escrita em nenhum arquivo, só o hash. Vale enquanto a janela estiver aberta: ao fechar, pede de novo. No navegador ela vale por no máximo 12 horas, ou 10 minutos depois que a página é fechada. Cinco senhas erradas seguidas travam por 1 minuto e geram um aviso. Os bloqueios e alertas funcionam mesmo sem ninguém entrar.

**Ligar ou desligar em cada máquina:** aba **Sistema**, "Pedir a senha para abrir o Mais Detect nesta máquina". Vem ligada. A mudança pede a senha, fica registrada em Logs e é mantida quando você instala uma versão nova por cima. Desligar só libera a abertura: mudar, pausar ou remover a proteção continua pedindo a senha.

## Se o Mais Detect parar

O monitor em segundo plano pergunta a cada 20 segundos se o Mais Detect responde. Se ele foi encerrado, é religado na hora. Se travou e não responde três vezes seguidas, é encerrado e aberto de novo. A tarefa periódica e o serviço **Mais Detect Reserva** fazem a mesma conferência a cada 5 minutos, para o caso de o monitor também ter sido derrubado.

Enquanto isso, a tela de senha avisa que o programa está sendo religado e entra sozinha quando ele volta. O botão **Religar agora** faz isso na hora e pede permissão de administrador do Windows.

Se cair 3 vezes em 1 hora, vem um alerta crítico: algo está derrubando o programa. Rode a Limpeza e confira as exclusões do antivírus. O motivo costuma aparecer em `C:\ProgramData\MaisDetect\maisdetect.log` e `auto.log`.

## O que ele monitora

**A cada 5 minutos (verificação rápida):** espaço em disco, Defender, firewall, portas abertas, serviços (SMBv1, RDP, Telnet...), softwares sem suporte, contas e política de senha, UAC, BitLocker, Secure Boot, WDigest, LLMNR, AutoRun, versão e suporte do Windows.

**A cada 15 minutos (verificação completa):** também busca atualizações pendentes no Windows Update, softwares desatualizados (winget) e lê o hardware (inventário e saúde dos discos).

**Eventos de segurança do Windows entre as verificações:**
- várias senhas erradas na mesma conta vindas da mesma origem (evento 4625), contadas em duas janelas: na última hora (5+ alerta, 20+ crítico) e nas últimas 24 h, para pegar ataques lentos (15+ alerta, 50+ crítico). Enquanto o ataque durar, ele também aparece nos achados e pesa na pontuação. Isso só funciona com a auditoria de falhas de logon ligada (correção "Auditar falhas de logon").
- conta criada, conta bloqueada, alguém adicionado a um grupo (crítico se for o grupo Administradores)
- novo serviço instalado
- ameaça detectada pelo Defender ou proteção em tempo real desligada
- log de segurança apagado

**O que mudou:** cada problema novo, cada problema resolvido e cada porta nova aberta vira um evento no painel.

Os botões "Verificar agora" e "Verificação completa" no painel disparam uma verificação na hora.

## Correções

A aba **Correções** usa o módulo `mais-detect-protect` (precisa estar na pasta ao lado, como vem no zip) e lista o que pode ser corrigido: SMBv1, firewall, NLA no RDP, LLMNR, AutoRun, WDigest, conta Convidado e auditoria de falhas de logon.

- Marque o que quer corrigir, clique em **Aplicar correções selecionadas** e confirme.
- Cada correção fica registrada em `C:\ProgramData\MaisDetect\journal.json` com o valor anterior, e aparece em "Correções aplicadas", com um botão **Desfazer**.

## Fechar portas

Na aba **Portas**, marque as portas abertas e clique em **Fechar portas selecionadas**. Cada porta ganha uma regra de bloqueio de entrada no Firewall do Windows (grupo "MaisDetect"): o programa continua rodando, mas ninguém de fora se conecta. Na linha da porta fechada aparece **Desfazer**, que remove a regra.

- Nada é fechado sozinho: o fechamento é sempre manual e pede confirmação.
- Portas de acesso remoto (RDP 3389, WinRM 5985/5986, SSH 22, VNC 5900) mostram um aviso em vermelho e exigem marcar "Entendo que posso perder o acesso remoto". Se você estiver acessando a máquina por elas, a conexão cai.
- Portas de compartilhamento (135, 139, 445) avisam que pastas e impressoras compartilhadas deixam de funcionar para outras máquinas.
- Com o firewall desligado, o bloqueio não tem efeito: o painel avisa.

## Proteção automática

A aba **Proteção** junta tudo do módulo `mais-detect-protect` no painel:

- **Instalar:** informe o nome do cliente, o identificador e a **rede liberada** (IPs ou redes que nunca serão bloqueados, já pré-preenchida com a rede da máquina). Confirme. São criadas tarefas agendadas como SYSTEM, que bloqueiam no firewall os IPs com muitas senhas erradas (força bruta) e liberam depois do prazo. A auditoria de falhas de logon também é ligada.
- **Listas de atacantes conhecidos** (opcional, ligado por padrão): bloqueia no firewall redes de listas públicas de atacantes, atualizadas sozinhas. A aba mostra cada lista com o crédito da fonte e tem o botão **Atualizar listas agora**.
- **Vigia de ransomware** (opcional, ligado por padrão): cria arquivos-isca e vigia cópias de sombra apagadas. Com sinal de ransomware, isola a máquina na rede e exclui (ou suspende, na dúvida) o programa suspeito. A resposta aparece em vermelho na aba, com **Desfazer** para retomar o processo ou devolver a máquina à rede.
- Os alertas da proteção (força bruta bloqueada, ransomware, listas) aparecem na aba Eventos e entram nos alertas por e-mail, Telegram e WhatsApp.
- A aba também mostra se os scripts estão assinados digitalmente (veja `mais-detect-protect\assinatura`).
- **Consultar ao vivo:** situação das tarefas, IPs bloqueados (com motivo, horário e validade, e botão **Desbloquear**), alertas de portas de risco e o registro da proteção. A aba se atualiza a cada 30 segundos.
- **Alterar** a configuração ou **Remover** a proteção. Ao remover, você escolhe se os IPs bloqueados também são liberados. As correções e as portas fechadas pelo painel não mudam.

## Descobrir IPs para a rede liberada

Na aba Proteção, ao lado de "Instalar proteção" (ou "Salvar alterações"), o botão **Descobrir IPs que acessam esta máquina** lista quem conversa com ela: conexões abertas agora, logons com senha certa e acessos por área de trabalho remota dos últimos 7 dias, gateway e DNS. Cada IP vem marcado como Recomendado (entrou com a senha certa, é gateway/DNS ou rede local conectada), Confira (só conexão aberta) ou Suspeito (errou a senha 3+ vezes sem nunca entrar, ou já bloqueado). Os recomendados já vêm marcados; ajuste e clique em "Adicionar marcados à rede liberada", depois em Instalar/Salvar. IP de rede local entra como a rede /24 inteira (ex.: 10.20.30.43 vira 10.20.30.0/24), sem repetir redes que já estão na lista, e os IPs soltos que ficam dentro dela saem da lista; IP público entra sozinho, para não liberar vizinhos de fora. Atacante também conversa com a máquina, por isso nada entra sem você marcar.

## Monitor em segundo plano (Sentinela)

Novo na v0.8 (precisa do módulo de proteção v0.7). Junto com a proteção automática fica sempre rodando um monitor (tarefa "Protecao sentinela", SYSTEM) que lê os registros do Windows (logon 4625, Kerberos, RDP, SMB, SSH, SQL Server) e bloqueia força bruta em segundos, e vigia as pastas de dados para pegar criptografia em massa (arquivos com conteúdo cifrado, extensões trocadas, bilhetes de resgate, iscas, cópias de sombra apagadas). Com sinal confirmado ele suspende o processo, isola a máquina na rede e, se o ataque vier de outro computador pela pasta compartilhada, bloqueia esse computador. Tudo aparece na aba Proteção (quadro "Monitor em segundo plano"), nos alertas e na Central, e pode ser desfeito.

Quem já tem a proteção instalada não precisa fazer nada: ao abrir a versão nova, o Mais Detect atualiza a proteção sozinho (mantendo cliente, rede liberada e opções) e remove as tarefas antigas. O Mais Detect confere a Sentinela a cada 2 minutos e religa se parar. Para testar: `mais-detect-protect\Testar-Sentinela.cmd`. Detalhes no README do módulo.

## Regras

A aba **Regras** lista tudo o que a proteção procura nesta máquina. Cada regra tem três estágios:

- **Ativado:** detecta, avisa e bloqueia onde a regra prevê bloqueio.
- **Observar:** detecta e avisa, mas nunca bloqueia. É o padrão das regras 9, 10, 12, 17, 18, 19, 33, 34, 35, 39, 40, 42, 43, 44, 47 e 49.
- **Desligado:** não faz nada.

Diminuir uma regra pede a senha de desinstalação; aumentar não pede. A mudança vale só nesta máquina, em até 30 segundos. O botão **Testar as regras** confere se o monitor enxerga os ataques, com comandos que não fazem nada.

**Máquina da rede interna** que testa várias contas, tenta contas que não existem ou insiste numa conta que nunca usou aqui é bloqueada sozinha, mesmo estando na rede liberada: 1 hora na primeira vez, 24 horas se repetir. Uma senha antiga salva só gera aviso. **Máquinas essenciais** (controlador de domínio, DNS, roteador, Central e as que você marcar) nunca são bloqueadas sozinhas: vem um alerta crítico, e o botão **Bloquear agora** fica na tela Logs.

**Regra 20, força bruta sem IP registrado:** quando o Windows não grava de onde veio a senha errada (aparece como "local"), a proteção cruza o horário dos erros com as conexões da Área de Trabalho Remota, os logs de FTP (FileZilla e IIS) e as conexões abertas. Bloqueia só com certeza; na dúvida, avisa e mostra os suspeitos. Também diz quando a origem é um programa, serviço ou tarefa da própria máquina. O FileZilla Server só ajuda com o registro em arquivo ligado (Settings, Logging), que vem desligado.

As regras de execução remota e de roubo de senhas usam a auditoria de criação de processos do Windows, que a proteção liga sozinha.

**Regras para servidores na cloud (32 a 39):**

- **32, credenciais da máquina:** só avisa de quem não é agente conhecido da Oracle, AWS, Azure ou Google. Pausa o programa apenas quando não há dúvida.
- **33, chaves de cloud e SSH:** vigia a leitura das pastas `.oci`, `.aws`, `.azure`, `.ssh` e parecidas. Para isso liga a auditoria de arquivos do Windows só nelas; ao desinstalar, a marcação das pastas é retirada.
- **34, agente parado:** só conta agente que já rodava nesta máquina. Em Ativado, religa o serviço.
- **35, porta exposta:** avisa quando RDP, SMB, WinRM, SSH ou banco recebe conexão direta da internet. A porta nunca é fechada sozinha.
- **36, servidor web ou SQL abrindo o prompt**, e **37, PowerShell escondido que baixa e executa:** programa que você conhece pode ser liberado passando a regra para Observar.
- **38, login certo depois de várias senhas erradas:** bloqueia o IP e avisa na hora que a conta pode estar comprometida. Quem já costuma entrar daquele endereço e errou algumas vezes não conta.
- **39, envio grande:** mais de 2 GB em 1 hora para fora por um mesmo programa, ou Rclone, Mega e parecidos. Só conta conexões IPv4 que a própria máquina abriu; backup e agentes conhecidos ficam de fora.

**Regras entre as máquinas (40 a 42):** precisam da Central 0.4.0 e do envio configurado em cada máquina (`Configurar-Envio.cmd`). A cada 30 segundos a máquina troca com a Central só os IPs que bloqueou e as entradas vindas de um lugar novo.

- **40, mesma conta em 3 ou mais máquinas em 10 minutos,** vinda de um lugar de onde nunca tinha entrado nelas.
- **41, IP que atacou uma máquina é bloqueado em todas do mesmo cliente.** Nada passa de um cliente para outro. Máquinas essenciais e as redes liberadas são respeitadas, há limite por hora, e liberar o IP na máquina atacada (ou na página do cliente, na Central) libera em todas.
- **42, máquina sem contato há mais de 10 minutos:** outra máquina do cliente manda o alerta. Cliente com uma máquina só não tem quem avise: aparece só na Central.

Sem a Central, essas três regras mostram o motivo na própria tela e não fazem nada.

**Invasor tentando ficar na máquina (43 a 47):** o que já existia quando a regra começou não vira alerta, só o que aparecer depois.

- **43, programa suspeito iniciando com o Windows,** e **44, tarefa agendada suspeita:** sem assinatura, em pasta temporária ou com comando escondido. Em Ativado, retira o item, e **Desfazer** o devolve.
- **45, gatilho escondido no WMI:** comando que o Windows roda sozinho e não aparece na inicialização nem nas tarefas. Só avisa.
- **46, tela de login adulterada:** Teclas de Aderência e parecidos trocados pelo prompt. Desfaz a troca.
- **47, acesso remoto novo:** AnyDesk, TeamViewer, RustDesk e parecidos na primeira vez em que são usados. Só avisa.

**Invasor se escondendo (48 a 51):**

- **48, exclusão nova no antivírus:** vale para o Defender. As exclusões do Trellix ficam no console ePO e não são vistas daqui.
- **49, programa do Windows usado para rodar vírus:** certutil, mshta, rundll32, regsvr32 e outros abrindo arquivo estranho. Em Ativado, pausa o programa.
- **50, Word, Excel ou PDF abrindo o prompt:** pausa só o prompt aberto, nunca o Word ou o Excel.
- **51, registro de eventos do Windows parado:** religa o serviço, porque sem ele a proteção não enxerga as senhas erradas.

**Contas e domínio (52 a 56):**

- **52, login fora do horário ou do lugar de costume:** começa depois de 14 dias de aprendizado e só para contas com 10 logins ou mais. Vê os logins pela rede e pela Área de Trabalho Remota, não os feitos no teclado da máquina. Um aviso por conta e motivo por dia. Contas de serviço ficam de fora.
- **53, conta parada há 90 dias ou mais que voltou a entrar:** compara com uma foto diária do último login. Em servidor comum, vale para as contas da própria máquina; no controlador, para o domínio inteiro (o Windows atualiza essa data com até 14 dias de atraso).
- **54, Kerberoasting,** e **55, DCSync:** só em controlador de domínio. Ligam duas auditorias do Windows, se estiverem desligadas, com Desfazer na aba Correções. A 54 só enxerga pedidos com a criptografia antiga (RC4), que é a que os invasores preferem. A 55 reconhece os controladores pela lista do domínio e avisa uma vez sobre a conta do Microsoft Entra Connect, que copia as senhas para sincronizar com a nuvem.
- **56, política de grupo alterada:** só em controlador de domínio, confere a cada 5 minutos. A política da nossa Implantação em rede não conta, mas só na versão exata que o Mais Detect gravou.

**Comportamento da máquina (57 e 58):**

- **57, programa novo falando com a internet:** começa 14 dias depois de instalar a 0.26.0, para conhecer primeiro quem já usa. Programa assinado em Arquivos de Programas ou no Windows só vai para os Logs; sem assinatura ou em pasta de usuário, avisa. Versão nova de programa conhecido e assinado não conta.
- **58, chamadas em intervalos regulares:** 12 ou mais conexões para o mesmo endereço, em 1 hora ou mais, com intervalo de 10 segundos a 30 minutos quase igual. Monitoramento e sincronização também fazem isso, por isso começa em Observar. Conexão que dura menos de um quarto de segundo pode não ser vista, e programa que mantém uma conexão só, aberta o tempo todo, não aparece aqui.

**Winthor e Oracle (59 a 62):**

- **59, programa do Winthor trocado ou novo:** o Mais Detect procura sozinho a pasta do Winthor nos discos e compartilhamentos do servidor e confere a cada 5 minutos o tamanho e a data dos programas dela. Informe o horário de atualização na tela Regras: dentro dele, a troca só vai para os Logs. Vale na máquina que guarda a pasta, não nas estações.
- **60, ataque ao Oracle:** em Oracle no Windows, lê o log de conexões do listener e o evento 34. Bloqueia só a máquina que nunca tinha usado o banco e que errou a senha 10 vezes em 10 minutos, ou que abriu 100 conexões em 5 minutos com um programa que não é do sistema. Máquina que já usava o banco nunca é bloqueada: só avisa. Nos 3 primeiros dias, nada é bloqueado. As senhas erradas de usuários comuns só aparecem se a auditoria do Oracle estiver gravando no Windows (`AUDIT_TRAIL=OS` e auditoria de logon); as entradas do SYS aparecem com `AUDIT_SYS_OPERATIONS=TRUE`. **Oracle em Linux:** a regra vê só o que sai das máquinas Windows (o SYS pela linha de comando e um programa abrindo muitas conexões).
- **61, cópia do banco fora do costume:** exp, expdp e arquivo .dmp aberto pela rede. Aprende o horário do backup em 2 dias.
- **62, Oracle abrindo o prompt:** só no servidor Oracle em Windows.

**Compartilhamentos e impressoras (63 a 65):**

- **63, muitos arquivos de uma vez:** 100 apagados ou movidos, ou 60 abertos pela mesma pessoa, em 2 minutos. Olha duas vezes por segundo quem está com arquivo aberto, sem ligar auditoria; por isso arquivo muito pequeno, aberto e fechado entre duas olhadas, pode escapar. A parte de arquivos apagados precisa da proteção contra ransomware ligada. O que se repete no mesmo horário em 2 dias deixa de avisar.
- **64, compartilhamento novo ou aberto para Todos:** os que já existiam não avisam; os que já aceitavam gravação de qualquer pessoa ficam listados uma vez nos Logs.
- **65, impressão usada para invadir:** o serviço de impressão abrindo o prompt, ou um programa de pasta temporária ou estranha. Vem em Ativado e só avisa. Instalar impressora ou driver não gera aviso.

**Usuários, coletores e rede (66 a 69):**

- **66, programa de pendrive ou da pasta temporária:** pausa (com Desfazer) só o programa sem assinatura digital aberto de pendrive, do disco do computador de quem acessa pela Área de Trabalho Remota, ou clicado direto num navegador, e-mail ou arquivo compactado. Programa assinado e instalador só vão para os Logs; o que for do Winthor só avisa. A pasta Downloads não entra. HD externo que o Windows trata como disco fixo não conta como pendrive.
- **67, máquina nova na rede:** 14 dias aprendendo; reconhece pela placa de rede, pelo nome ou, de outra rede, pela faixa de IP.
- **68, conta de serviço ou de coletor na Área de Trabalho Remota:** 14 dias aprendendo; depois, um aviso por conta e rede nova.
- **69, NTLMv1 ou SMBv1 em uso:** diz qual equipamento é, uma vez por semana.

## Recomendações

O Mais Detect observa por 14 dias o normal desta máquina: programas, horários, contas e quanto cada programa envia. Tudo fica na própria máquina. Depois disso, a aba **Recomendações** mostra sugestões, cada uma com o motivo e o que muda:

- liberar um uso repetido que dispara uma regra, só para aquele comando ou programa exato;
- aumentar o limite de envio de um programa, só no horário em que ele costuma enviar;
- passar para Ativado uma regra em Observar que não deu alarme falso;
- retirar uma liberação que não é mais usada.

**Nada muda sozinho.** Você escolhe **Aplicar**, **Lembrar depois** ou **Ignorar**, e o que foi aplicado tem **Desfazer**. O que diminui a proteção pede a senha. Regra que protege de ataque grave nunca recebe sugestão para afrouxar. Se houve sinal de ataque nos últimos 14 dias, o Mais Detect para de sugerir liberações, para não aprender o ataque como se fosse normal.

## No Gerenciador de Tarefas

| Na aba Processos | Na aba Detalhes | O que é |
|---|---|---|
| Mais Detect - motor | `MaisDetect.exe` | Faz as verificações e atende a janela |
| Mais Detect - proteção em tempo real | `MaisDetect-Protecao.exe` | Vigia força bruta, ransomware e as regras |
| Mais Detect - janela | `MaisDetect-Janela.exe` | A janela aberta, uma por usuário |
| MaisDetectReserva | `MaisDetectReserva.exe` | O serviço que religa os outros |

Tarefas curtas, que abrem e fecham sozinhas, e a varredura da Limpeza continuam aparecendo como Windows PowerShell.

Os programas ficam em `C:\Program Files\MaisDetect\programa` e não têm assinatura digital. Se o antivírus barrar um deles, o Mais Detect volta sozinho para o Windows PowerShell, com a mesma proteção; o motivo fica em `C:\ProgramData\MaisDetect\auto.log`. Para manter o nome, libere essa pasta no console do antivírus (Trellix ePO, por exemplo) e rode o instalador de novo. Eles só aceitam rodar o próprio Mais Detect instalado, nenhum outro script.

## Implantação em rede

> **Ainda não testada num domínio de verdade.** A instalação do pacote foi testada em Windows Server real, mas a política de grupo só pode ser conferida num domínio. Comece por 1 a 5 máquinas.

A aba **Implantação em rede** só aparece quando o Mais Detect está instalado num **controlador de domínio**. Ela lista os computadores do domínio e a situação de cada um.

1. **Antes de começar:** se as máquinas usam Trellix, crie a exclusão do Mais Detect no console ePO. O recurso Gerenciamento de Política de Grupo precisa estar instalado no servidor.
2. Confira **O que vai no pacote**: nome do cliente, redes liberadas e o que mais enviar. Central, alertas e chaves vêm desmarcados, porque um administrador de qualquer máquina do domínio consegue ler o que vai no pacote.
3. Marque de 1 a 5 máquinas e clique em **Instalar pela política (recomendado)**. Digite um administrador do domínio. A senha é usada só naquela hora e não fica gravada.
4. **Reinicie as máquinas do piloto.** Elas só passam a receber a política depois disso. Cada uma confere o pacote, instala sozinha e o resultado aparece na tabela.
5. Quando uma delas der certo, use **Liberar para todas**. As outras máquinas instalam sozinhas em até 2 horas. Os controladores de domínio ficam de fora.

**Instalar agora** usa o PowerShell remoto (WinRM), 5 máquinas por vez. Costuma funcionar em servidores; no Windows 10 e no 11 esse acesso vem desligado, então use a política. **Atualizar** leva a versão deste servidor para as outras e mantém a configuração de cada uma. **Desinstalar** pede também a senha de desinstalação. **Parar** apaga a política: nenhuma máquina nova instala, e quem já tem o Mais Detect continua protegido.

## Logs

Tudo o que o Mais Detect viu e fez, do mais novo para o mais antigo, por 90 dias. Filtra por período, tipo, gravidade, regra e texto, e exporta CSV (até 5.000 linhas) e PDF (até 1.000). Senhas que apareçam em linhas de comando são escondidas. Os arquivos ficam em `C:\ProgramData\MaisDetect` e só administradores leem.

## Falso positivo

Na Visão geral, clique num achado para ver os detalhes. Dentro deles, em **Não é um problema nesta máquina?**, dá para marcá-lo como falso positivo, com senha e motivo. Ele sai da lista, da pontuação e dos avisos só nesta máquina e vai para **Ignorados**, de onde pode voltar. Se a situação mudar (outro programa na porta, conta nova, piora), volta a avisar sozinho. Os bloqueios da proteção continuam funcionando.

## Bloqueio

A aba **Bloqueio** junta tudo o que bloqueia ataques no firewall:

- **Manter a proteção sempre ativa** (ligado por padrão): ao iniciar, e a cada 30 minutos, o Mais Detect confere se a proteção automática está instalada e instala sozinho se não estiver, com o nome do cliente e a rede local liberada. Se você remover a proteção na aba Proteção, esta opção é desligada junto.
- **Iniciar / Parar bloqueios:** parar desativa as regras de IPs bloqueados (força bruta e listas) sem apagar nada. Os ataques continuam registrados, mas não são bloqueados. Iniciar volta tudo. Portas fechadas, correções e a resposta a ransomware não mudam.
- **Força bruta:** quantas senhas erradas, em quantos minutos e por quantas horas o IP fica bloqueado (0 = permanente).
- **Listas de atacantes:** marque as listas prontas que quer usar e adicione **suas próprias listas**, quantas quiser: cole um endereço **https** com um IP ou faixa por linha (ex.: `203.0.113.0/24`; linhas com `#` são ignoradas). O nome é opcional e o endereço da página do GitHub também serve. As listas adicionadas por você bloqueiam entrada e saída.
- **Consulta de reputação:** liga ou desliga o AbuseIPDB e o VirusTotal e troca as chaves. A chave salva nunca aparece inteira.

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

## Limpeza de malware

O menu **Limpeza** procura mineradores, ransomware e outros malwares na máquina inteira ou só numa pasta. O motor é o LimpaMaquina 2.1, que fica na pasta `limpeza`.

1. **Começar a varredura.** Ela só lê: arquivos, processos, memória, tarefas, serviços, registro e WMI. Pode ser parada no meio.
2. **Escolher.** O resultado mostra o que foi confirmado, o que é suspeito e o que vale conferir. Desmarque o que não quer mexer. Clique numa linha para ver assinatura, linha de comando e SHA-256.
3. **Limpar.** Antes de começar, a limpeza confere tudo de novo. Por padrão, o que sai fica guardado e volta pela aba **Guardados**. A opção "Apagar de vez os confirmados" não guarda cópia. Uma limpeza em andamento não pode ser interrompida.

- **Arquivos criptografados** nunca são apagados: vão para a pasta `_LimpaMaquina` do mesmo disco. A ferramenta tenta recuperar com as chaves e as cópias de sombra que encontrar. Se você conseguir a chave depois, informe na aba "Arquivos criptografados".
- **Opções extras da limpeza:** varredura do Defender (a offline reinicia a máquina), reparo do Windows (DISM e SFC), reforço das defesas e desligar a rede. Com a rede desligada você perde o acesso remoto, e ela só volta pelo painel, na frente da máquina.
- **Requisitos:** PowerShell 3.0 de 64 bits ou mais novo, que já vem no Windows desde o Server 2012. As DLLs do Visual C++ que o YARA usa (da Microsoft) vão na pasta `limpeza\bin`: não precisa instalar nada.
- **Antivírus:** a pasta `limpeza` tem as regras que descrevem malwares, e o antivírus pode confundir com um. Libere `C:\Program Files\MaisDetect\limpeza` no console (Trellix ePO, por exemplo). Se ele remover a pasta, só o menu Limpeza para.
- **Regras de detecção:** o botão "Atualizar regras" baixa as novas da internet.
- **Dados:** `C:\ProgramData\MaisDetect\limpeza`, só para administradores e SYSTEM.
- **Licenças:** o YARA, as regras e as listas são de terceiros (veja `limpeza\bin` e `limpeza\dados`). As regras da Elastic usam a Elastic License 2.0, que não permite oferecer o software a terceiros como serviço gerenciado. Confira isso antes de usar em clientes.
- O agente de análise gerado pela Central não leva a limpeza.

## Mineração de criptomoeda (Detect 0.9 / Protect 0.8)

A Sentinela também vigia mineração escondida (cryptojacking). Ela confere cada processo novo (evento 4688) e, a cada minuto, os processos em execução.

- **Sinal forte:** programa de mineração conhecido (xmrig, nbminer, t-rex, lolminer...), linha de comando de pool (`stratum+tcp://`, `--donate-level`, `-a rx/0`...) conexão a pool conhecido (pelo DNS, em qualquer porta), ou porta de pool com CPU acima de 30% por 2 minutos. Nesse caso fecha e exclui o programa e bloqueia o pool no firewall; suspeita só pela porta, em programa instalado normalmente, apenas suspende.
- **Sinal fraco:** só conexão a porta de pool, ou CPU acima de 30% por 10 minutos em pasta de usuário ou temporária, programa sem assinatura com CPU alta e internet, ou CPU ocupada que nenhum programa visível explica (possível programa escondido). Nesse caso só alerta, no máximo uma vez a cada 6 h.

Tudo pode ser desfeito na aba Proteção, em "Mineração". Política `Mineracao`: `Ativo`, `SuspenderProcesso`, `BloquearPool`, `CpuLimite`, `CpuMinutos` e `ProcessosPermitidos` (programas que podem usar muita CPU, como render ou compilação). Para desligar: desmarque no painel, ou use `Install-MDProtection -SemMineracao`. Para testar: o `Testar-Sentinela.cmd` roda uma cópia do ping.exe chamada xmrig.exe.

**Bloqueios de IP agrupados:** os IPs bloqueados por força bruta ficam em poucas regras de firewall (`Mais Detect: bloqueio de IPs (força bruta) N`, até 500 IPs cada), e não mais uma regra por IP. Num ataque com centenas de IPs, criar uma regra por IP deixava o firewall do Windows e o log de eventos em 100% de CPU. A Sentinela junta os bloqueios novos e atualiza o firewall no máximo a cada 10 s; desbloquear e o vencimento só tiram o IP da regra. Bloqueios de versões antigas são convertidos na instalação. A rodada periódica de força bruta não relê o log quando a Sentinela está rodando, e a tarefa antiga "Protecao forca bruta (evento)" é removida se tiver sobrado.

**Componente nativo e modo reserva:** a parte em C# da Sentinela é compilada uma vez só, na instalação (pelo painel), para `C:\ProgramData\MaisDetect\nativo\MaisDetect.Nativo.<hash>.dll`. A tarefa só carrega essa DLL, sem chamar o compilador (csc.exe), que alguns antivírus seguram (ex.: Trellix). Se não houver DLL e o compilador não responder em 90 s, a Sentinela roda no **modo reserva** (só PowerShell), com a mesma proteção. O painel mostra o modo. Se ela travar, um cão de guarda interno encerra o processo após 5 min sem sinal e grava no `auto.log` em que etapa travou; o Mais Detect e a tarefa religam.

## Análise da rede (novo na 0.10)

A aba **Análise da rede** analisa o ambiente do cliente a partir desta máquina: procura os outros aparelhos da rede (computadores, servidores, impressoras, câmeras, roteadores, NAS...) e mostra as vulnerabilidades encontradas em cada um. Ela **só analisa**: não muda nada nos aparelhos, não bloqueia nada e não precisa de configuração.

- As redes desta máquina já vêm preenchidas. Clique em **Analisar a rede**. Para outra faixa, escreva uma por linha (`192.168.0.0/24`, `192.168.0.10-50` ou um IP). Só redes internas (10.x, 172.16-31.x, 192.168.x, 100.64-127.x), até 4096 endereços.
- Como acha os aparelhos: ping, portas comuns (para quem bloqueia ping) e a tabela ARP da rede local.
- Verifica cerca de 70 portas (mais de 120 com "Verificar mais portas") e identifica: SMBv1 ligado, assinatura SMB não exigida, Windows sem suporte (versão lida pelo SMB, sem senha), Área de Trabalho Remota sem NLA, Telnet, FTP anônimo, VNC sem senha, Redis/Elasticsearch/Memcached sem senha, API do Docker aberta, ADB do Android, bancos de dados expostos, SNMP com a comunidade "public", painéis de administração sem HTTPS, certificados vencidos, OpenSSH antigo, portas de DVR/câmeras, PPTP, Winbox, protocolos industriais, e a rede como um todo (câmeras e impressoras na mesma rede dos computadores, risco de captura de senhas por NetBIOS + SMB sem assinatura, RDP espalhado, aparelhos não identificados).
- Senhas: nenhuma é testada, só os acessos anônimos/padrão que qualquer auditoria testa (FTP anônimo e SNMP "public").
- Leva de 1 a alguns minutos. O antivírus ou o firewall de outros aparelhos pode registrar a varredura: avise o cliente antes.
- **Exportar relatório (PDF)** gera o relatório da análise com a marca Mais Dados, para entregar ao cliente.
- O resultado fica em `C:\ProgramData\MaisDetect\rede.json` e as 30 últimas análises em `C:\ProgramData\MaisDetect\rede\`. A lista de fabricantes de placas de rede (IEEE) é baixada uma vez em `oui.csv`.
- Na primeira análise o Windows compila o componente de varredura (até 1 minuto) em `C:\ProgramData\MaisDetect\nativo`. Se o antivírus segurar o compilador, libere essa pasta.
- Precisa do arquivo `MaisDetect.Rede.ps1` na mesma pasta do `MaisDetect.ps1` (vem no zip; a instalação copia os dois).

## Cliente de análise (novo na 0.11)

`MaisDetect.ps1 -Analise` é o modo usado pelo pacote **Análise Windows (.zip)** que o Mais Detect Central gera por cliente (`Analisar-MaisDetect.cmd`). Ele **só lê**: não carrega a proteção, não bloqueia IP, não fecha porta, não aplica correção e não cria tarefa. O painel abre só com as abas de leitura, a verificação completa e a análise da rede rodam sozinhas, e o resultado (máquina + rede) vai para a Central com o token e o endereço do `cliente.json` do pacote, conferindo a impressão digital do certificado da Central. Os arquivos ficam na subpasta `resultado` do pacote.


### Rede do cliente na análise (0.12)

O cliente de análise procura as outras máquinas como o nmap: ping (duas tentativas), conexão em 27 portas comuns (porta fechada que responde também conta como máquina ligada) e ARP na rede local. Cada máquina encontrada é verificada em mais de 130 portas e testada para SMBv1, SMB sem assinatura, RDP sem NLA, Telnet, FTP anônimo, VNC sem senha, bancos sem senha, SNMP "public", painéis sem HTTPS, certificados vencidos, Windows sem suporte e outros. Só leitura: não tenta senhas nem explora falhas.

Faixas: a rede de cada placa (redes maiores que /20 viram a /22 da máquina) e a /24 do gateway e dos DNS quando ficam em outra sub-rede. No fim, a tela mostra a faixa, quantos endereços foram verificados, quantos responderam e o que cada máquina tem. Se ninguém responder, aparece o motivo provável. Cada placa de rede (rede local, VPN) vira uma faixa separada e é analisada à parte.

Análise profunda (0.12, motor de rede 2.0): cada máquina encontrada é verificada em perto de 1.400 portas TCP (1 a 1024 e as altas mais usadas). Toda porta aberta é identificada pelo que responde (banner, cabeçalho HTTP, versão do MySQL/SQL Server) e a versão é comparada com falhas conhecidas: vsftpd 2.3.4, ProFTPD, OpenSSH (regreSSHion), Apache 2.4.49/2.4.50, nginx, IIS, PHP, OpenSSL (Heartbleed), Exim, RomPager, DVRs uc-httpd/GoAhead/Boa, Webmin, Jenkins, Exchange, MySQL, SQL Server, Tomcat (Ghostcat), MiniUPnPd, libupnp, Samba (SambaCry), BIND, e pelo build do Windows: BlueKeep, EternalBlue e SMBGhost. Também: TLS (SSL 3.0, TLS 1.0/1.1, cifras RC4/3DES/DES/EXPORT/NULL, certificado vencido, autoassinado, chave fraca, SHA-1), SSH (algoritmos fracos e Terrapin), web (.git, .env, server-status, phpinfo, phpMyAdmin, Tomcat Manager, Spring Actuator, console Werkzeug, JBoss, Solr, Kubernetes, .svn, backup.zip, listagem de diretório), SNMP com detalhes e comunidade "private", UPnP/SSDP (modelo e firmware), mDNS, versão do DNS, LDAP anônimo (nível funcional do AD e leitura do diretório) e SMB anônimo (compartilhamentos que abrem sem senha). Continua só leitura: não tenta senhas, não explora falhas e não altera nada.

## Inventário

A aba **Inventário** mostra o espaço livre de cada unidade (alerta abaixo de 10%, crítico abaixo de 5% ou 2 GB), o equipamento (fabricante, modelo, número de série, processador, memória, placa-mãe, BIOS, TPM, data de instalação do Windows), os discos físicos com a saúde informada pelo Windows (disco com problema vira achado crítico), os pentes de memória e as placas de rede conectadas. A lista de programas instalados fica na aba Softwares.

**Garantia:** a data exata de fim de garantia só sai pela API de cada fabricante, que exige cadastro. Por isso o painel mostra o número de série e um botão que abre a consulta no site do fabricante. Em máquinas Dell, o link já abre a página da própria máquina.

## CPU e memória no limite

O Mais Detect mede a CPU e a memória a cada 30 segundos, sem precisar da proteção automática. Quando a **média de 5 minutos** chega a **90%**, ele registra um evento, mostra o achado "CPU no limite" ou "Memória no limite" (que também vai para a Central) com os programas que mais usam, e envia o aviso pelos canais da aba Alertas. Picos curtos não avisam. O evento é um só por ocorrência, e outro registra quando o uso volta ao normal (5 pontos abaixo do limite). O envio sai na verificação seguinte, em geral até 5 minutos depois.

Os limites (CPU, memória e minutos) mudam na aba **Alertas**. A aba **Inventário** mostra média, pico e tempo no limite nas últimas 24 h (recomeça quando o Mais Detect reinicia). Em servidor com SQL Server, que costuma reservar quase toda a memória, suba o limite de memória ou limite a memória do SQL. O cliente de análise, que roda uma vez e sai, não faz essa medição.

## Alertas na hora

Na aba **Alertas**, ligue o envio e escolha o que avisa: força bruta, novo administrador, Defender desligado ou ameaça detectada, suspeita de ransomware, mineração, CPU ou memória no limite, qualquer outro problema crítico novo e, se quiser, também os de nível Alerta. Cada verificação junta tudo numa mensagem só, e o mesmo aviso não se repete dentro do intervalo escolhido (padrão 1 hora). Eventos com mais de 1 hora (por exemplo, de quando a máquina estava desligada) não são enviados.

Canais, todos opcionais e ao mesmo tempo:
- **E-mail:** servidor SMTP com STARTTLS na porta 587 (a porta 465 não funciona). No Gmail e no Microsoft 365, use uma senha de app.
- **Telegram:** token de um bot criado no @BotFather e o chat ID (pessoa, grupo ou @canal).
- **WhatsApp:** pelo CallMeBot (gratuito, só para o seu próprio número) ou por uma URL de um serviço seu (Z-API, Twilio via n8n/Make etc.), que recebe um POST com `{"phone": ..., "message": ...}`.

O botão **Enviar mensagem de teste** usa o que está no formulário, mesmo antes de salvar.

A configuração fica em `C:\ProgramData\MaisDetect\alertas.json`, e cada máquina tem a sua, então cada cliente pode ter contatos diferentes. Senhas, tokens e chaves ficam cifrados (DPAPI da máquina) e só administradores leem o arquivo. Para distribuir para todas as máquinas de um cliente, coloque um `alertas.json` ao lado do `MaisDetect.ps1` (ou em `C:\ProgramData\MaisDetect`), com os segredos em texto. Na primeira execução ele é importado e os segredos são cifrados. Depois, apague a cópia em texto.

## Exportar PDF

O botão **Exportar PDF** gera o relatório completo (achados, atualizações, softwares, inventário, portas, eventos e correções). Na janela própria, você escolhe onde salvar. No navegador, ele abre a impressão: escolha "Salvar como PDF".

## Configuração

Fica em `C:\ProgramData\MaisDetect\config.json`:

```json
{ "Cliente": "Padaria Silva", "Intervalo": 5, "IntervaloCompleto": 15, "Porta": 8787, "Central": "", "ProtecaoAutomatica": true }
```

Também dá para passar na linha de comando: `MaisDetect.ps1 -Cliente "ACME" -Intervalo 5 -Central "\\servidor\maisdetect"`.

Na mesma pasta ficam `alertas.json`, `estado.json`, `historico.json`, `eventos.json`, `maisdetect.log` e `relatorios\`.

## Mais Detect SOC

O SOC é um painel separado, onde a equipe acompanha as máquinas de todos os clientes. A Mais Detect Central continua igual e as duas podem ser usadas juntas.

- **Ligar:** na aba Sistema, em "Mais Detect SOC", digite o IP ou o nome do servidor do SOC e clique em Ligar ao SOC. A porta é a 9443, a não ser que você escreva outra (`servidor:porta`). A máquina entra no cliente com o nome dado na instalação e aparece em até 1 minuto. Precisa do SOC 0.1.1 ou mais novo.
- **Muitas máquinas de uma vez:** no SOC, em Clientes, baixe o arquivo `Ligar-ao-SOC.cmd` do cliente e rode em cada uma. Ele vale por 7 dias.
- **O que vai:** os eventos do menu Logs, o resultado da última verificação e o uso de CPU, memória e disco. Alertas e críticos vão em segundos; o resto vai uma vez por minuto. Os logs brutos do Windows ficam na máquina.
- **Sem internet ou com o SOC parado:** nada se perde. A máquina guarda e envia quando voltar. A proteção não depende do SOC para agir.
- **Segurança:** a conexão sai da máquina (nenhuma porta é aberta), sempre por HTTPS, e só com o certificado do seu SOC. Cada máquina tem uma chave própria.
- **Desligar:** botão Desligar do SOC, na aba Sistema, ou `Ligar-SOC.ps1 -Desligar`, em `C:\Program Files\MaisDetect`.

- **Ações à distância:** a lista de ações é fechada, não existe "rode este comando". A máquina busca a ordem numa conexão que ela mesma abre, e cada ação entra nos Logs com o nome de quem pediu e o motivo. Para recusar, desmarque "Aceitar ações pedidas pelo SOC" na aba Sistema.
- **Máquina isolada:** só conversa com o SOC e volta à rede sozinha no fim do prazo, mesmo com o SOC desligado. Para voltar antes, use "Voltar à rede agora" na aba Sistema.

## Vários clientes

O jeito recomendado é o **Mais Detect Central** (pasta `mais-detect-central`, zip `MaisDetect-Central.zip`): um painel único pela internet com todos os clientes e o relatório mensal em PDF. Cada máquina envia o estado a cada 5 minutos com `agente\Configurar-Envio.cmd`.

Alternativa sem servidor (pasta compartilhada): defina `Central` com uma pasta compartilhada (ex.: `\\servidor\maisdetect`). A cada verificação, cada máquina grava `Central\<Cliente>\<Cliente>_<Maquina>.json`. Depois, rode `Consolidar.cmd` para gerar o painel geral com todos os clientes, as máquinas, os problemas mais comuns e as máquinas que pararam de reportar há mais de 7 dias.

Para coleta única via RMM/GPO, sem ficar rodando: `MaisDetect.ps1 -UmaVez`.

## Suposições

- Windows Server 2012 a 2025 e Windows 10/11, com o PowerShell que já vem no Windows (3.0 ou mais novo).
- **Server 2012 e 2012 R2:** a janela própria funciona sem instalar nada. Só para usar o painel no navegador: ele não abre no Internet Explorer, então instale o Chrome 109, o Edge 109 ou o Firefox ESR 115 (últimas versões para eles). O monitoramento e os bloqueios não dependem do navegador. Nesses Windows não existem winget, Windows Defender nem os reforços do Defender: esses itens aparecem como indisponíveis.
- O painel só é acessível pela própria máquina (localhost).
- Instalado como serviço, ele roda como SYSTEM, e aí o winget não funciona. Nesse caso, a checagem de softwares desatualizados aparece como indisponível.
- Datas de fim de suporte do Windows conferidas em 12/2026.
- O bloqueio automático de IPs por força bruta é feito pelo módulo `mais-detect-protect` e controlado pela aba Proteção. Em emergência, `Desinstalar-Protect-Emergencia.cmd` (na pasta do módulo) remove tudo sem o painel e desliga "Manter a proteção sempre ativa" (senão o Mais Detect reinstalaria em até 30 minutos). Para religar, use a aba Bloqueio.
