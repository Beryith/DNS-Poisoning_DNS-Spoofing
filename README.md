# 🌐 DNS Poisoning & DNS Spoofing

## 📌 Description
Ce projet illustre une attaque de type **Empoisonnement DNS** (aussi appelée **DNS Spoofing**).  
L’objectif est de montrer comment un attaquant peut **corrompre le cache DNS** ou injecter de fausses réponses DNS afin de rediriger un utilisateur vers un site malveillant au lieu du site légitime.

---

## ⚔️ Objectifs pédagogiques
- Comprendre le rôle et le fonctionnement du **DNS**.  
- Identifier les **failles de sécurité** liées au protocole DNS.  
- Mettre en œuvre une attaque de type **Man-in-the-Middle** via falsification de réponses DNS.  
- Observer les impacts sur la navigation et la sécurité des utilisateurs.  

---

## 🏗️ Architecture du TP
Le scénario repose sur trois acteurs :
- **Victime** : utilisateur qui effectue une requête DNS.  
- **Attaquant** : machine qui envoie de fausses réponses DNS.  
- **Serveur DNS légitime** : serveur normalement chargé de résoudre les noms de domaine.  

Flux : Victime → Attaquant (réponse falsifiée) → Site malveillant.

---

## 📂 Structure du projet
| Fichier/Dossier | Rôle |
|-----------------|------|
| **dns_spoof.py** | Script Python pour falsifier les réponses DNS |
| **requirements.txt** | Dépendances nécessaires (Scapy, etc.) |
| **README.md** | Documentation du projet |

---

## 🚀 Installation & Utilisation
### Prérequis
- Linux (Ubuntu/Kali recommandé)  
- Droits administrateur (root)  
- Python 3 + Scapy  

### Étapes
```bash
# Cloner le dépôt
git clone https://github.com/Beryith/DNS-Poisoning_DNS-Spoofing.git
cd DNS-Poisoning_DNS-Spoofing

# Installer les dépendances
pip install -r requirements.txt

# Lancer le spoofing DNS
sudo python3 dns_spoof.py
```

---

## ⚠️ Avertissement
Ce projet est destiné **uniquement à des fins pédagogiques et de laboratoire**.  
L’utilisation de DNS spoofing sur un réseau réel sans autorisation est **illégale** et constitue une violation de la sécurité informatique.

---

## 📌 Améliorations possibles
- Ajout d’un module de **capture de paquets** pour analyser les requêtes/réponses DNS.  
- Intégration d’un **système de détection** pour montrer les contre-mesures.  
- Automatisation complète du scénario avec interface utilisateur.  
