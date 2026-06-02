#!/usr/bin/env python3
"""
AWS Security Group Auditor
Détecte les règles de groupe de sécurité trop permissives (0.0.0.0/0)
"""

import boto3
import json
from datetime import datetime
from colorama import init, Fore, Style

# Initialiser colorama pour les couleurs dans le terminal
init(autoreset=True)

# Configuration des ports dangereux
DANGEROUS_PORTS = {
    22: "SSH - Accès shell à distance",
    3389: "RDP - Bureau à distance Windows",
    27017: "MongoDB - Base de données NoSQL",
    6379: "Redis - Cache/Base de données",
    3306: "MySQL - Base de données",
    5432: "PostgreSQL - Base de données",
    1433: "MSSQL - Base de données Microsoft",
    9200: "Elasticsearch - Moteur de recherche",
    9300: "Elasticsearch - Communication entre nœuds",
    11211: "Memcached - Cache (risque amplification DDoS)",
    27018: "MongoDB - Port alternatif",
    27019: "MongoDB - Port alternatif",
    5000: "Redis - Port alternatif",
}

# Ports sensibles mais parfois nécessaires (affichage en warning)
SENSITIVE_PORTS = {
    80: "HTTP - Serveur web (moins critique mais à vérifier)",
    443: "HTTPS - Serveur web sécurisé",
    8080: "HTTP Alternatif",
    8443: "HTTPS Alternatif",
}


def get_all_security_groups(ec2_client):
    """Récupère tous les Security Groups du compte AWS"""
    try:
        response = ec2_client.describe_security_groups()
        return response['SecurityGroups']
    except Exception as e:
        print(f"{Fore.RED}[ERREUR] Impossible de récupérer les Security Groups: {e}")
        return []


def analyze_security_group(sg):
    """Analyse un Security Group et retourne les règles problématiques"""
    issues = []
    group_name = sg.get('GroupName', 'Sans nom')
    group_id = sg.get('GroupId', 'Inconnu')
    description = sg.get('Description', 'Pas de description')
    
    # Analyser les règles entrantes (Ingress)
    for permission in sg.get('IpPermissions', []):
        from_port = permission.get('FromPort')
        to_port = permission.get('ToPort')
        ip_protocol = permission.get('IpProtocol', '-1')
        
        # Vérifier les plages CIDR autorisées
        for ip_range in permission.get('IpRanges', []):
            cidr = ip_range.get('CidrIp', '')
            
            # Détection de 0.0.0.0/0 (tout le monde)
            if cidr == '0.0.0.0/0':
                if from_port == to_port:  # Port unique
                    port = from_port
                    issue = check_port_danger(port, group_name, group_id, cidr, ip_protocol)
                    if issue:
                        issues.append(issue)
                elif from_port and to_port:  # Plage de ports
                    issue = {
                        'severity': 'HIGH',
                        'group_name': group_name,
                        'group_id': group_id,
                        'type': f'Port range {from_port}-{to_port}',
                        'protocol': ip_protocol,
                        'cidr': cidr,
                        'message': f"⚠️  Plage de ports {from_port}-{to_port} ouverte à 0.0.0.0/0"
                    }
                    issues.append(issue)
    
    return issues


def check_port_danger(port, group_name, group_id, cidr, protocol):
    """Vérifie si un port est dangereux et retourne les infos"""
    if port in DANGEROUS_PORTS:
        return {
            'severity': 'CRITICAL',
            'group_name': group_name,
            'group_id': group_id,
            'port': port,
            'service': DANGEROUS_PORTS[port],
            'protocol': protocol,
            'cidr': cidr,
            'message': f"🔴 PORT CRITIQUE {port} ouvert à {cidr} !"
        }
    elif port in SENSITIVE_PORTS:
        return {
            'severity': 'WARNING',
            'group_name': group_name,
            'group_id': group_id,
            'port': port,
            'service': SENSITIVE_PORTS[port],
            'protocol': protocol,
            'cidr': cidr,
            'message': f"🟡 Port {port} ouvert à {cidr} (vérifier si nécessaire)"
        }
    else:
        # Port non standard mais ouvert à 0.0.0.0/0
        return {
            'severity': 'MEDIUM',
            'group_name': group_name,
            'group_id': group_id,
            'port': port,
            'service': 'Port non standard',
            'protocol': protocol,
            'cidr': cidr,
            'message': f"🟠 Port {port} ({protocol}) ouvert à {cidr} - À vérifier"
        }


def generate_report(issues):
    """Génère un rapport détaillé"""
    if not issues:
        print(f"\n{Fore.GREEN}{'='*60}")
        print(f"{Fore.GREEN}✅ FÉLICITATIONS ! Aucune règle dangereuse trouvée.")
        print(f"{Fore.GREEN}{'='*60}\n")
        return
    
    # Compter par sévérité
    critical = [i for i in issues if i['severity'] == 'CRITICAL']
    high = [i for i in issues if i['severity'] == 'HIGH']
    medium = [i for i in issues if i['severity'] == 'MEDIUM']
    warning = [i for i in issues if i['severity'] == 'WARNING']
    
    print(f"\n{Fore.RED}{'='*60}")
    print(f"{Fore.RED}🚨 RAPPORT D'AUDIT DE SÉCURITÉ AWS 🚨")
    print(f"{Fore.RED}{'='*60}")
    print(f"\n📅 Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"📊 Résumé des vulnérabilités trouvées:")
    print(f"   🔴 CRITIQUE: {len(critical)}")
    print(f"   🟠 HAUTE: {len(high)}")
    print(f"   🟡 MOYENNE: {len(medium)}")
    print(f"   ⚠️  WARNING: {len(warning)}")
    
    # Détail des problèmes CRITIQUES
    if critical:
        print(f"\n{Fore.RED}{'━'*60}")
        print(f"{Fore.RED}🔴 PROBLÈMES CRITIQUES (À CORRIGER IMMÉDIATEMENT)")
        print(f"{Fore.RED}{'━'*60}")
        for issue in critical:
            print(f"\n📦 Groupe: {issue['group_name']} ({issue['group_id']})")
            print(f"   🔥 {issue['message']}")
            print(f"   📝 Service: {issue['service']}")
            print(f"   🔧 Correction: Restreindre le CIDR à une IP spécifique ou supprimer la règle")
    
    # Détail des problèmes HAUT
    if high:
        print(f"\n{Fore.YELLOW}{'━'*60}")
        print(f"{Fore.YELLOW}🟠 PROBLÈMES HAUTE PRIORITÉ")
        print(f"{Fore.YELLOW}{'━'*60}")
        for issue in high:
            print(f"\n📦 Groupe: {issue['group_name']} ({issue['group_id']})")
            print(f"   ⚠️  {issue['message']}")
    
    # Détail des problèmes MOYENS
    if medium:
        print(f"\n{Fore.BLUE}{'━'*60}")
        print(f"{Fore.BLUE}🟡 PROBLÈMES MOYENNE PRIORITÉ")
        print(f"{Fore.BLUE}{'━'*60}")
        for issue in medium:
            print(f"\n📦 Groupe: {issue['group_name']} ({issue['group_id']})")
            print(f"   {issue['message']}")
    
    # Recommandations
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"{Fore.CYAN}💡 RECOMMANDATIONS")
    print(f"{Fore.CYAN}{'='*60}")
    print("""
1. 🔴 PORTS CRITIQUES (22, 3389, 27017, 6379, etc.):
   → Ne JAMAIS les ouvrir à 0.0.0.0/0
   → Utiliser des IPs spécifiques ou un VPN/Bastion

2. 🟠 PORTS SENSIBLES (80, 443, etc.):
   → Vérifier si l'application nécessite vraiment un accès public
   → Utiliser un Load Balancer avec WAF si possible

3. 🟡 PRINCIPE DU MOINDRE PRIVILÈGE:
   → Ouvrir uniquement les ports nécessaires
   → Ouvrir uniquement aux IPs qui en ont besoin
   
4. 🛡️ BONNES PRATIQUES:
   → Utiliser AWS Security Hub pour un audit continu
   → Mettre en place des règles AWS Config
   → Réviser régulièrement les Security Groups
    """)


def export_to_json(issues, filename="audit_report.json"):
    """Exporte le rapport au format JSON"""
    report = {
        "timestamp": datetime.now().isoformat(),
        "total_issues": len(issues),
        "findings": issues
    }
    with open(filename, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"\n📄 Rapport exporté dans {filename}")


def main():
    """Fonction principale"""
    print(f"{Fore.CYAN}🚀 Démarrage de l'audit des Security Groups AWS...\n")
    
    # Initialiser le client EC2
    try:
        ec2_client = boto3.client('ec2')
        # Tester la connexion
        ec2_client.describe_security_groups(MaxResults=1)
        print(f"{Fore.GREEN}✅ Connexion AWS établie\n")
    except Exception as e:
        print(f"{Fore.RED}❌ Erreur de connexion AWS: {e}")
        print(f"{Fore.YELLOW}Vérifiez que 'aws configure' a été exécuté correctement")
        return
    
    # Récupérer tous les Security Groups
    security_groups = get_all_security_groups(ec2_client)
    print(f"📊 {len(security_groups)} Security Group(s) trouvé(s)\n")
    
    # Analyser chaque Security Group
    all_issues = []
    for sg in security_groups:
        issues = analyze_security_group(sg)
        all_issues.extend(issues)
    
    # Générer le rapport
    generate_report(all_issues)
    
    # Exporter en JSON
    if all_issues:
        export_to_json(all_issues)
    
    print(f"\n{Fore.GREEN}✅ Audit terminé !")


if __name__ == "__main__":
    main()
