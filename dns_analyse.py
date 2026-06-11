"""
Partie A : Analyseur DNS Passif
=======================================
Usage   :
    sudo python3 dns_analyse.py -i <interface> [-f top_n]

Exemples :
    sudo python3 dns_analyse.py -i eth0
    sudo python3 dns_analyse.py -i eth0 -f 5
"""

import argparse
import sys
import signal
import threading
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, IP, UDP, DNS, DNSQR, DNSRR
except ImportError:
    print("[ERREUR] Scapy n'est pas installé. pip install scapy")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────
#  ÉTAT GLOBAL
# ─────────────────────────────────────────────────────────────
domain_counter = defaultdict(int)   # Fréquence par domaine demandé
running = True                       # Contrôle du thread de statistiques


# ─────────────────────────────────────────────────────────────
#  DÉCODAGE SÉCURISÉ D'UN NOM DNS
# ─────────────────────────────────────────────────────────────
def decode_dns_name(name) -> str:
    """Convertit un nom DNS Scapy (bytes ou str) en chaîne lisible."""
    if isinstance(name, bytes):
        return name.decode("utf-8", errors="replace").rstrip(".")
    return str(name).rstrip(".")


# ─────────────────────────────────────────────────────────────
#  MAPPING TYPE DNS → LABEL LISIBLE
# ─────────────────────────────────────────────────────────────
DNS_TYPES = {
    1:  "A",
    2:  "NS",
    5:  "CNAME",
    6:  "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

def dns_type_str(qtype: int) -> str:
    return DNS_TYPES.get(qtype, f"TYPE{qtype}")


# ─────────────────────────────────────────────────────────────
#  CALLBACK : TRAITEMENT DE CHAQUE PAQUET
# ─────────────────────────────────────────────────────────────
def process_dns_packet(pkt):
    """
    Analyse un paquet DNS capturé.
    - Si qr == 0 : c'est une REQUÊTE  → affiche client, domaine, type
    - Si qr == 1 : c'est une RÉPONSE  → affiche domaine, IP retournée, TTL
    """
    if not (IP in pkt and DNS in pkt):
        return

    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    dns = pkt[DNS]
    src_ip = pkt[IP].src

    # ── REQUÊTE DNS (qr = 0) ──────────────────────────────────
    if dns.qr == 0 and dns.qdcount > 0 and dns.qd:
        qname = decode_dns_name(dns.qd.qname)
        qtype = dns_type_str(dns.qd.qtype)
        domain_counter[qname] += 1

        print(f"  [REQUÊTE]  {ts} | Client : {src_ip:<15} | "
              f"Domaine : {qname:<35} | Type : {qtype}")

    # ── RÉPONSE DNS (qr = 1) ──────────────────────────────────
    elif dns.qr == 1 and dns.ancount > 0:
        # Parcours de toutes les entrées de la section Answer
        rr = dns.an
        while rr:
            if hasattr(rr, "rrname") and hasattr(rr, "rdata"):
                rname = decode_dns_name(rr.rrname)
                rdata = rr.rdata
                ttl   = getattr(rr, "ttl", "N/A")

                # Pour les enregistrements A/AAAA, rdata est l'IP (str)
                # Pour CNAME/NS/MX, c'est un nom (bytes)
                if isinstance(rdata, bytes):
                    rdata = decode_dns_name(rdata)

                print(f"  [RÉPONSE]  {ts} | Domaine : {rname:<35} | "
                      f"Réponse : {str(rdata):<20} | TTL : {ttl}s")
            rr = rr.payload if hasattr(rr, "payload") and isinstance(rr.payload, DNSRR) else None


# ─────────────────────────────────────────────────────────────
#  THREAD : STATISTIQUES TOUTES LES 30 SECONDES
# ─────────────────────────────────────────────────────────────
def stats_thread(top_n: int, interval: int = 30):
    """
    Affiche périodiquement (toutes les `interval` secondes) les N domaines
    les plus fréquemment demandés, sans interrompre la capture.
    """
    import time
    while running:
        time.sleep(interval)
        if not running:
            break
        print(f"\n  ┌─── TOP {top_n} DOMAINES (dernière fenêtre) ───────────────────┐")
        sorted_domains = sorted(domain_counter.items(),
                                key=lambda x: x[1], reverse=True)
        for rank, (domain, count) in enumerate(sorted_domains[:top_n], 1):
            print(f"  │  {rank:>2}. {domain:<40} {count:>4} requête(s)")
        print("  └────────────────────────────────────────────────────────┘\n")


# ─────────────────────────────────────────────────────────────
#  INTERRUPTION PROPRE
# ─────────────────────────────────────────────────────────────
def graceful_exit(signum=None, frame=None):
    global running
    running = False
    print("\n\n[*] Arrêt de la capture DNS.")
    print(f"\n  Résumé : {sum(domain_counter.values())} requêtes capturées "
          f"sur {len(domain_counter)} domaines distincts.")
    sys.exit(0)


# ─────────────────────────────────────────────────────────────
#  POINT D'ENTRÉE
# ─────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Analyseur DNS passif — TP2 Partie A"
    )
    parser.add_argument("-i", "--interface", required=True,
                        help="Interface réseau (ex: eth0)")
    parser.add_argument("-f", "--top", type=int, default=10,
                        help="Nombre de domaines affichés dans le top (défaut: 10)")
    parser.add_argument("--interval", type=int, default=30,
                        help="Intervalle d'affichage des stats en secondes (défaut: 30)")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, graceful_exit)

    print("=" * 65)
    print("  TP2-A — Analyseur DNS Passif")
    print("=" * 65)
    print(f"  Interface     : {args.interface}")
    print(f"  Top N domaines: {args.top} (toutes les {args.interval}s)")
    print("  Ctrl+C pour arrêter.")
    print("=" * 65 + "\n")

    # Lancement du thread de statistiques périodiques
    t = threading.Thread(
        target=stats_thread,
        args=(args.top, args.interval),
        daemon=True
    )
    t.start()

    # Capture filtrée sur le trafic DNS (UDP port 53)
    sniff(
        iface=args.interface,
        filter="udp port 53",
        prn=process_dns_packet,
        store=False
    )


if __name__ == "__main__":
    import os
    if os.geteuid() != 0:
        print("[ERREUR] Privilèges root requis. Utilisez sudo.")
        sys.exit(1)
    main()