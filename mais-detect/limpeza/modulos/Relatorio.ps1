# relatorio
function Html([string]$s) { [Net.WebUtility]::HtmlEncode($s) }
function Salvar-ListaCripto {
    if ($script:Cripto.Count) { $script:Cripto | Select-Object Tipo, Caminho, Limpo, Ext, Tamanho, Isolado, @{ n = 'Recuperado'; e = { [bool]$_.Recuperado } } | Export-Csv (Join-Path $script:Raiz 'arquivos-criptografados.csv') -NoTypeInformation -Encoding UTF8 }
}
function Gerar-Relatorio([int]$restantes) {
    Completar-Detalhes
    $modo = if ($Limpar) { 'Limpeza' } else { 'Varredura (nada foi alterado)' }
    $o = [ordered]@{ maquina = [Environment]::MachineName; data = (Get-Date).ToString('s'); modo = $modo; versao = $script:Versao; confirmados = @($script:Achados | Where-Object Nivel -eq 'CONFIRMADO').Count; suspeitos = @($script:Achados | Where-Object Nivel -eq 'SUSPEITO').Count; criptografados = $script:Cripto.Count; recuperados = $script:Recuperados.Count; restantes = $restantes; reiniciar = [bool]$script:Reiniciar; incompleto = [bool]$script:Incompleto; familias = $script:Familia; avisos = $script:Avisos; historico = @($script:Historico | ForEach-Object { @{ data = $_.Data.ToString('s'); evento = $_.O; detalhe = $_.Q } }); achados = @($script:Achados | Select-Object Nivel, Categoria, Alvo, Motivo, Resultado, Acao, Detalhes); arquivosLidos = [long]$script:Motor.Arquivos }
    [IO.File]::WriteAllText((Join-Path $script:Raiz 'relatorio.json'), ($o | ConvertTo-Json -Compress -Depth 6), [Text.Encoding]::UTF8)
    Salvar-ListaCripto
    $s = New-Object Text.StringBuilder
    [void]$s.Append("<!doctype html><html lang=pt-BR><meta charset=utf-8><title>LimpaMaquina</title><style>body{font:15px Segoe UI,sans-serif;margin:2em;color:#222}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left;vertical-align:top;word-break:break-word}.CONFIRMADO{color:#b00020;font-weight:600}.SUSPEITO{color:#9a5b00;font-weight:600}</style><h1>LimpaMaquina: $(Html $o.maquina)</h1><p>$(Html $modo), $($o.data)</p><p>Confirmados: <b>$($o.confirmados)</b> | Suspeitos: <b>$($o.suspeitos)</b> | Criptografados: <b>$($o.criptografados)</b> | Recuperados: <b>$($o.recuperados)</b></p>")
    if ($Limpar) { [void]$s.Append($(if ($restantes) { "<p class=CONFIRMADO>$restantes item(ns) ainda na maquina depois da limpeza. Veja a coluna Resultado.</p>" } else { '<p>A verificacao final nao encontrou itens restantes.</p>' })) }
    if ($script:Incompleto) { [void]$s.Append('<p class=CONFIRMADO>Parte da analise nao terminou. Nao considere a maquina limpa.</p>') }
    if ($script:Reiniciar) { [void]$s.Append('<p class=SUSPEITO>Reinicie a maquina para concluir e varra de novo.</p>') }
    foreach ($f in $script:Familia) { [void]$s.Append("<p>Familia provavel: <b>$(Html $f.Nome)</b> ($($f.Arquivos) arquivos, $($f.Notas) notas). $(Html $f.Dica)</p>") }
    if ($script:Cripto.Count) { [void]$s.Append('<p>Confira se surgiu decriptador: <a href="https://www.nomoreransom.org/pt/decryption-tools.html">No More Ransom</a> e <a href="https://id-ransomware.malwarehunterteam.com/">ID Ransomware</a>.</p>') }
    foreach ($a in $script:Avisos) { [void]$s.Append("<p class=SUSPEITO>Aviso: $(Html $a)</p>") }
    if ($script:Historico.Count) {
        [void]$s.Append('<h2>Linha do tempo</h2><table><tr><th>Quando<th>O que<th>Detalhe</tr>')
        foreach ($x in ($script:Historico | Select-Object -Last 300)) { [void]$s.Append("<tr><td>$($x.Data.ToString('dd/MM/yyyy HH:mm:ss'))<td>$(Html $x.O)<td>$(Html $x.Q)</tr>") }
        [void]$s.Append('</table>')
    }
    [void]$s.Append('<h2>Achados</h2><table><tr><th>Nivel<th>Categoria<th>Alvo<th>Motivo<th>Resultado</tr>')
    foreach ($a in ($script:Achados | Sort-Object { @('CONFIRMADO', 'SUSPEITO', 'INFO').IndexOf($_.Nivel) } | Select-Object -First 5000)) { [void]$s.Append("<tr><td class=$($a.Nivel)>$($a.Nivel)<td>$(Html $a.Categoria)<td>$(Html $a.Alvo)<td>$(Html $a.Motivo)<td>$(Html $a.Resultado)</tr>") }
    [void]$s.Append('</table></html>')
    [IO.File]::WriteAllText((Join-Path $script:Raiz 'relatorio.html'), $s.ToString(), [Text.Encoding]::UTF8)
}

