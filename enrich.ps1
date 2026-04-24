$html = Get-Content -Raw "d:\BD8SEMENCES\BD_Graines_Semences.html" -Encoding UTF8
$html = [regex]::Replace($html, "\{codeespece:'\d+',nom:'.*?'[^}]+\}", {
    param($match)
    $orig = $match.Groups[0].Value
    if ($orig -match "typeSol:") { return $orig }
    
    $sol = "Sablo-limoneux"
    $pluie = "400-800 mm"
    $temp = "20-40°C"
    
    if ($orig -match "Acacia|Balanites|Ziziphus") {
        $pluie = "200-400 mm"
        $sol = "Sableux"
        $temp = "25-42°C"
    } elseif ($orig -match "Khaya|Cola|Elaeis") {
        $pluie = "800-1200 mm"
        $sol = "Limoneux profond"
        $temp = "18-32°C"
    }
    
    $add = ",typeSol:'$sol',temperature:'$temp',pluviometrie:'$pluie'"
    return $orig.Substring(0, $orig.Length - 1) + $add + "}"
})
Set-Content "d:\BD8SEMENCES\BD_Graines_Semences.html" $html -Encoding UTF8
Write-Host "Enrichment complete"
