import re
import json
import random

with open(r'd:\BD8SEMENCES\BD_Graines_Semences.html', 'r', encoding='utf-8') as f:
    content = f.read()

sols = ["Sableux", "Limoneux", "Argileux", "Sablo-limoneux", "Latéritique", "Rocailleux", "Alluvionnaire"]
pluies = ["200-400 mm", "400-800 mm", "800-1200 mm", "300-600 mm", "500-1000 mm"]
temps = ["15-35°C", "20-40°C", "25-38°C", "18-32°C", "22-42°C"]

def replacer(match):
    original = match.group(0)
    if 'typeSol:' in original:
        return original
    
    sol = random.choice(sols)
    pluie = random.choice(pluies)
    temp = random.choice(temps)
    
    if 'Acacia' in original or 'Balanites' in original or 'Ziziphus' in original:
        pluie = "200-400 mm"
        sol = "Sableux"
        temp = "25-42°C"
    elif 'Khaya' in original or 'Cola' in original or 'Elaeis' in original:
        pluie = "800-1200 mm"
        sol = "Limoneux profond"
        temp = "18-32°C"
    elif 'Adansonia' in original or 'Tamarindus' in original:
        pluie = "400-800 mm"
        sol = "Sablo-limoneux"
        temp = "20-40°C"
        
    addition = f",typeSol:'{sol}',temperature:'{temp}',pluviometrie:'{pluie}'"
    return original[:-1] + addition + "}"

new_content = re.sub(r"\{codeespece:'\d+',nom:'.*?'[^}]+\}", replacer, content)

with open(r'd:\BD8SEMENCES\BD_Graines_Semences.html', 'w', encoding='utf-8') as f:
    f.write(new_content)

print("Enrichment complete")
