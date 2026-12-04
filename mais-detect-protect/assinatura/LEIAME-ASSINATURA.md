# Assinatura digital dos scripts do Mais Detect

## Para que serve

- O Windows deixa de mostrar aviso ao rodar os scripts e permite usar a política **AllSigned** nos clientes, que só deixa rodar script assinado.
- Se alguém alterar um script depois de assinado, a assinatura quebra (`HashMismatch`) e o painel mostra isso (`Get-MDSignatureStatus`).

## O que você precisa: um certificado de assinatura de código

É um certificado do tipo **Code Signing** (OV ou EV), emitido em nome da sua empresa (CNPJ) por uma autoridade certificadora reconhecida pelo Windows. Exemplos de emissores: DigiCert, Sectigo, GlobalSign e SSL.com; no Brasil, revendedores como Certisign também vendem.

- **Validação:** a AC confere a empresa (documentos, telefone). Leva de alguns dias a 2 semanas.
- **Custo:** em geral algumas centenas de dólares por ano (OV). O EV é mais caro e quase não muda nada para scripts PowerShell.
- **Formato:** desde junho de 2023, a chave privada vem obrigatoriamente num **token USB ou HSM na nuvem**, não mais num .pfx. Com o token conectado e o driver instalado, o certificado aparece no Windows e o script o encontra sozinho.
- **Assinar não é a mesma coisa que o Windows confiar:** com certificado de AC pública, os clientes já confiam sem configurar nada. Na primeira vez que rodar, o PowerShell pode perguntar se confia no editor; responda "Sempre executar" ou distribua o certificado em "Editores Confiáveis" por GPO.

Nada disso é comprado nem configurado automaticamente pelo Mais Detect.

## Como assinar

Na pasta `mais-detect-protect\assinatura`, numa janela do PowerShell:

```powershell
.\Assinar-Scripts.ps1 -Verificar             # só mostra a situação de cada arquivo
.\Assinar-Scripts.ps1                        # assina tudo com o certificado instalado (token conectado)
.\Assinar-Scripts.ps1 -Thumbprint <impressão> # se houver mais de um certificado
.\Assinar-Scripts.ps1 -PfxPath C:\certs\empresa.pfx   # certificado em arquivo (pede a senha, não guarda)
```

Assine **sempre por último**, depois de qualquer alteração, porque mexer num arquivo assinado invalida a assinatura. O script usa carimbo de tempo (DigiCert), então a assinatura continua válida depois que o certificado vencer.

## Para testar sem comprar nada

```powershell
.\Assinar-Scripts.ps1 -CriarCertificadoTeste
```

Esse comando cria um certificado autoassinado, assina os scripts e exporta `MaisDetect-teste.cer`. Ele só vale nas máquinas onde você importar esse `.cer` em **Autoridades de Certificação Raiz Confiáveis** e em **Editores Confiáveis** (`certlm.msc`). Não use em clientes: é só para testar o fluxo.

## Nos clientes

- Hoje os `.cmd` chamam o PowerShell com `-ExecutionPolicy Bypass`, então os scripts rodam mesmo sem assinatura.
- Depois de assinar com o certificado definitivo, você pode trocar para `-ExecutionPolicy AllSigned` nos `.cmd` e nas tarefas agendadas. Aí qualquer script alterado ou sem assinatura é recusado.
