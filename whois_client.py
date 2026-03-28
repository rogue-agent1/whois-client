#!/usr/bin/env python3
"""whois_client - WHOIS lookup from scratch."""
import argparse, socket

SERVERS = {"com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
           "org": "whois.pir.org", "io": "whois.nic.io", "dev": "whois.nic.google",
           "ai": "whois.nic.ai", "me": "whois.nic.me", "co": "whois.nic.co"}

def whois(domain, server=None):
    tld = domain.rsplit('.', 1)[-1].lower()
    server = server or SERVERS.get(tld, f"whois.nic.{tld}")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10); sock.connect((server, 43))
        sock.sendall(f"{domain}\r\n".encode())
        response = b''
        while True:
            data = sock.recv(4096)
            if not data: break
            response += data
        sock.close()
        return response.decode(errors='replace')
    except Exception as e:
        return f"Error: {e}"

def main():
    p = argparse.ArgumentParser(description="WHOIS lookup")
    p.add_argument("domain")
    p.add_argument("-s", "--server")
    p.add_argument("--brief", action="store_true")
    args = p.parse_args()
    result = whois(args.domain, args.server)
    if args.brief:
        for line in result.splitlines():
            ll = line.lower()
            if any(k in ll for k in ['domain name', 'registrar', 'creation', 'expir', 'name server', 'status']):
                print(line)
    else:
        print(result)

if __name__ == "__main__":
    main()
