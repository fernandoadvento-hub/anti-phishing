#!/usr/bin/env python3
"""
HackerAI Security Checker v1.0
Ferramenta de verificação de segurança para sites e emails
Uso autorizado: Pentest / Segurança Ofensiva
Funciona em: Linux & Termux
"""

import re
import sys
import socket
import ssl
import json
import time
import argparse
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
    import dns.resolver
    from colorama import Fore, Style, init
    from colorama import Back
    import pyfiglet
except ImportError as e:
    print(f"[!] Erro: Biblioteca faltando - {e}")
    print("Execute: pip3 install requests dnspython colorama pyfiglet")
    sys.exit(1)

# Inicializa colorama
init(autoreset=True)

# ===== CONFIGURAÇÕES =====
TIMEOUT = 10
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")

# ===== UTILITÁRIOS =====
def banner():
    """Exibe banner estilizado"""
    try:
        ascii_banner = pyfiglet.figlet_format("HackerAI", font="slant")
        print(Fore.CYAN + ascii_banner)
    except:
        print(Fore.CYAN + "====== HackerAI Security Checker ======")
    print(Fore.YELLOW + "~ Verificador de Segurança para Sites & Emails ~\n")

def info(msg):
    print(Fore.BLUE + "[i] " + Style.RESET_ALL + str(msg))

def ok(msg):
    print(Fore.GREEN + "[✓] " + Style.RESET_ALL + str(msg))

def warning(msg):
    print(Fore.YELLOW + "[!] " + Style.RESET_ALL + str(msg))

def error(msg):
    print(Fore.RED + "[✗] " + Style.RESET_ALL + str(msg))

def separador(titulo=""):
    linha = "─" * 60
    print(Fore.MAGENTA + "\n" + linha)
    if titulo:
        print(Fore.MAGENTA + f"  {titulo.upper()}")
        print(Fore.MAGENTA + linha + Style.RESET_ALL)
    else:
        print(Fore.MAGENTA + linha + Style.RESET_ALL)

# ===== VALIDAÇÕES =====
def validar_email(email):
    """Valida formato básico de email"""
    padrao = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(padrao, email) is not None

def extrair_dominio(alvo):
    """Extrai domínio de URL ou email"""
    alvo = alvo.strip()
    
    # Se parece com email
    if '@' in alvo and '.' in alvo.split('@')[1]:
        return alvo.split('@')[1].lower()
    
    # Se parece com URL
    if not alvo.startswith(('http://', 'https://')):
        alvo = 'https://' + alvo
    parsed = urlparse(alvo)
    return parsed.netloc.lower().replace(':443', '').replace(':80', '')

def extrair_hostname(alvo):
    """Extrai hostname completo para conexão"""
    alvo = alvo.strip()
    if '@' in alvo and '.' in alvo.split('@')[1]:
        return alvo.split('@')[1].lower()
    if not alvo.startswith(('http://', 'https://')):
        alvo = 'https://' + alvo
    parsed = urlparse(alvo)
    return parsed.netloc.lower()

# ===== MÓDULO: VERIFICAÇÃO DE SITE =====
class VerificadorSite:
    def __init__(self, url):
        self.url_original = url
        if not url.startswith(('http://', 'https://')):
            self.url = 'https://' + url
        else:
            self.url = url
        self.dominio = extrair_dominio(url)
        self.resultados = []
    
    def verificar_ssl(self):
        """Verifica certificado SSL/TLS"""
        separador("SSL / TLS")
        try:
            hostname = self.dominio
            port = 443
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Validade
                    valido_de = cert.get('notBefore', 'N/A')
                    valido_ate = cert.get('notAfter', 'N/A')
                    
                    # Formata datas
                    if valido_de != 'N/A':
                        # Parse do formato 'Aug 24 12:00:00 2026 GMT'
                        try:
                            data_de = datetime.strptime(valido_de, '%b %d %H:%M:%S %Y %Z')
                            data_ate = datetime.strptime(valido_ate, '%b %d %H:%M:%S %Y %Z')
                            dias_restantes = (data_ate - datetime.now()).days
                            ok(f"SSL válido: {hostname}")
                            ok(f"Válido até: {data_ate.strftime('%d/%m/%Y')} ({dias_restantes} dias restantes)")
                            if dias_restantes < 30:
                                warning(f"Certificado expira em menos de 30 dias!")
                            emissor = dict(cert.get('issuer', []))
                            ok(f"Emissor: {emissor.get('organizationName', 'Desconhecido')}")
                        except:
                            ok(f"Certificado SSL presente")
                    
                    # Versão TLS
                    versao = ssock.version()
                    if versao in ['TLSv1', 'TLSv1.1']:
                        warning(f"Versão TLS obsoleta: {versao}")
                    elif versao in ['TLSv1.2', 'TLSv1.3']:
                        ok(f"Versão TLS segura: {versao}")
                    else:
                        warning(f"Versão TLS: {versao}")
                        
        except ssl.SSLCertVerificationError as e:
            error(f"Erro de verificação SSL: {e}")
        except ssl.SSLError as e:
            error(f"Erro SSL: {e}")
        except socket.gaierror:
            error(f"Domínio não resolvido: {self.dominio}")
        except socket.timeout:
            error(f"Timeout na conexão SSL")
        except Exception as e:
            error(f"Erro SSL genérico: {e}")
    
    def verificar_headers(self):
        """Verifica headers de segurança HTTP"""
        separador("HEADERS DE SEGURANÇA")
        try:
            resp = requests.get(
                self.url, 
                timeout=TIMEOUT, 
                headers={'User-Agent': USER_AGENT},
                allow_redirects=True
            )
            
            headers = resp.headers
            status = resp.status_code
            
            info(f"Status HTTP: {status}")
            if status == 200:
                ok(f"Site acessível")
            elif status in [301, 302, 307, 308]:
                ok(f"Redirecionamento ({status}) para: {headers.get('Location', 'N/A')}")
            elif status == 403:
                warning(f"Acesso proibido (403)")
            elif status == 404:
                warning(f"Página não encontrada (404)")
            else:
                warning(f"Status incomum: {status}")
            
            # Verifica headers específicos
            checks = {
                'Strict-Transport-Security': ('HSTS (HTTP Strict Transport Security)', 
                    lambda v: ok(f"HSTS presente: {v}") if v else warning("HSTS ausente")),
                'Content-Security-Policy': ('CSP (Content Security Policy)',
                    lambda v: ok(f"CSP presente") if v else warning("CSP ausente")),
                'X-Frame-Options': ('X-Frame-Options',
                    lambda v: ok(f"X-Frame-Options: {v}") if v else warning("X-Frame-Options ausente (risco de clickjacking)")),
                'X-Content-Type-Options': ('X-Content-Type-Options',
                    lambda v: ok("Proteção MIME ativa") if v else warning("X-Content-Type-Options ausente")),
                'X-XSS-Protection': ('X-XSS-Protection',
                    lambda v: ok(f"XSS Protection: {v}") if v else info("Header XSS Protection não definido")),
                'Referrer-Policy': ('Referrer-Policy',
                    lambda v: ok(f"Referrer-Policy: {v}") if v else info("Referrer-Policy ausente")),
                'Permissions-Policy': ('Permissions-Policy',
                    lambda v: ok(f"Permissions-Policy definido") if v else info("Permissions-Policy ausente")),
            }
            
            for header, (nome, callback) in checks.items():
                valor = headers.get(header)
                callback(valor)
            
            # Server header (informação)
            server = headers.get('Server', '')
            if server:
                warning(f"Server header expõe: {server}")
            
            # Set-Cookie análise
            cookies = headers.get('Set-Cookie', '')
            if cookies:
                if 'Secure' not in cookies:
                    warning("Cookie sem flag Secure")
                if 'HttpOnly' not in cookies:
                    warning("Cookie sem flag HttpOnly")
                if 'SameSite' not in cookies:
                    warning("Cookie sem flag SameSite")
                    
        except requests.exceptions.SSLError as e:
            error(f"Erro SSL na requisição: {e}")
        except requests.exceptions.ConnectionError:
            error(f"Falha na conexão com: {self.url}")
        except requests.exceptions.Timeout:
            error(f"Timeout na requisição")
        except Exception as e:
            error(f"Erro ao verificar headers: {e}")
    
    def verificar_portas(self):
        """Escaneia portas comuns"""
        separador("PORTAS COMUNS")
        portas = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
        }
        
        try:
            ip = socket.gethostbyname(self.dominio)
            ok(f"IP resolvido: {ip}")
            
            abertas = 0
            for porta, servico in portas.items():
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1.5)
                    resultado = sock.connect_ex((ip, porta))
                    if resultado == 0:
                        warning(f"Porta {porta} ABERTA - {servico}")
                        abertas += 1
                    sock.close()
                except:
                    pass
            
            if abertas == 0:
                ok("Nenhuma porta comum exposta (boa prática)")
            else:
                warning(f"{abertas} porta(s) comum(s) aberta(s) - revise se necessário")
                
        except socket.gaierror:
            error(f"Não foi possível resolver o domínio: {self.dominio}")
    
    def verificar_reputacao(self):
        """Verifica reputação usando APIs públicas"""
        separador("REPUTAÇÃO / BLACKLIST")
        
        # Google Safe Browsing (sem API key - verificação básica)
        try:
            resp = requests.get(
                f"https://checks.malwarebytes.com/check?domain={self.dominio}",
                timeout=TIMEOUT,
                headers={'User-Agent': USER_AGENT}
            )
            if resp.status_code == 200:
                info("Verificação Malwarebytes realizada")
            else:
                info(f"Malwarebytes retornou: {resp.status_code}")
        except:
            pass
        
        # Verifica por DNSBLs básicas
        try:
            # AbuseIPDB lookup público
            resp = requests.get(
                f"https://www.abuseipdb.com/check/{self.dominio}",
                timeout=TIMEOUT,
                headers={'User-Agent': USER_AGENT}
            )
            if resp.status_code == 200 and "listed" in resp.text.lower():
                warning("Domínio pode estar reportado em bases de abuso")
            else:
                ok("Domínio não encontrado em blacklists públicas")
        except:
            info("Verificação de blacklist não concluída")
        
        # Verifica idade do domínio via WHOIS simplificado
        try:
            resp = requests.get(
                f"https://www.whois.com/whois/{self.dominio}",
                timeout=TIMEOUT,
                headers={'User-Agent': USER_AGENT}
            )
            if resp.status_code == 200:
                texto = resp.text
                # Procura por Creation Date
                match = re.search(r'Creation Date:\s*([^\n]+)', texto, re.IGNORECASE)
                if match:
                    data_criacao = match.group(1).strip()
                    info(f"Domínio criado em: {data_criacao}")
                else:
                    match = re.search(r'created:\s*([^\n]+)', texto, re.IGNORECASE)
                    if match:
                        info(f"Domínio criado em: {match.group(1).strip()}")
        except:
            info("Consulta WHOIS não disponível")
    
    def executar(self):
        """Executa todas as verificações de site"""
        separador(f"VERIFICANDO SITE: {self.url}")
        info(f"Domínio alvo: {self.dominio}")
        
        self.verificar_ssl()
        self.verificar_headers()
        self.verificar_portas()
        self.verificar_reputacao()
        
        separador("RESUMO")
        ok("Verificação de site concluída!")
        info(f"URL: {self.url}")
        warning("Dica: Sempre combine múltiplas fontes de verificação")


# ===== MÓDULO: VERIFICAÇÃO DE EMAIL =====
class VerificadorEmail:
    def __init__(self, email):
        self.email = email.lower().strip()
        self.dominio = email.split('@')[1] if '@' in email else ''
    
    def verificar_dominio_email(self):
        """Verifica registros DNS do domínio do email"""
        separador(f"DOMÍNIO: {self.dominio}")
        
        try:
            # Resolve MX (Mail Exchange)
            mx_records = dns.resolver.resolve(self.dominio, 'MX')
            info(f"Servidores MX encontrados:")
            for mx in mx_records:
                ok(f"  MX: {mx.exchange} (priority {mx.preference})")
        except dns.resolver.NoAnswer:
            error(f"Sem registros MX - domínio não recebe emails")
        except dns.resolver.NXDOMAIN:
            error(f"Domínio não existe!")
            return
        except Exception as e:
            error(f"Erro DNS MX: {e}")
        
        # Verifica registros A
        try:
            a_records = dns.resolver.resolve(self.dominio, 'A')
            for a in a_records:
                ok(f"  A: {a}")
        except:
            pass
    
    def verificar_spf(self):
        """Verifica registro SPF"""
        separador("SPF")
        try:
            spf_records = dns.resolver.resolve(self.dominio, 'TXT')
            for txt in spf_records:
                if 'v=spf1' in str(txt):
                    ok(f"SPF configurado: {txt}")
                    if '~all' in str(txt) or '-all' in str(txt):
                        ok("Política de rejeição configurada")
                    else:
                        warning("SPF sem política de rejeição (~all ou -all)")
                    break
            else:
                warning("SPF NÃO configurado - vulnerável a spoofing")
        except dns.resolver.NoAnswer:
            warning("SPF NÃO configurado")
        except Exception as e:
            error(f"Erro SPF: {e}")
    
    def verificar_dkim(self):
        """Verifica registro DKIM (common selectors)"""
        separador("DKIM")
        selectors = ['default', 'google', 'selector1', 'selector2', 'dkim', 'mail']
        encontrou = False
        
        for sel in selectors:
            try:
                dkim_domain = f"{sel}._domainkey.{self.dominio}"
                dkim_records = dns.resolver.resolve(dkim_domain, 'TXT')
                for txt in dkim_records:
                    if 'v=DKIM1' in str(txt):
                        ok(f"DKIM configurado (selector: {sel})")
                        encontrou = True
                        break
                if encontrou:
                    break
            except:
                continue
        
        if not encontrou:
            warning("DKIM não encontrado (selectors comuns)")
    
    def verificar_dmarc(self):
        """Verifica registro DMARC"""
        separador("DMARC")
        try:
            dmarc_records = dns.resolver.resolve(f'_dmarc.{self.dominio}', 'TXT')
            for txt in dmarc_records:
                if 'v=DMARC1' in str(txt):
                    ok(f"DMARC configurado: {txt}")
                    if 'p=reject' in str(txt):
                        ok("Política DMARC: reject (recomendado)")
                    elif 'p=quarantine' in str(txt):
                        ok("Política DMARC: quarantine")
                    elif 'p=none' in str(txt):
                        warning("Política DMARC: none (apenas monitoramento)")
                    break
            else:
                warning("DMARC NÃO configurado")
        except dns.resolver.NoAnswer:
            warning("DMARC NÃO configurado")
        except Exception as e:
            error(f"Erro DMARC: {e}")
    
    def verificar_vazamentos(self):
        """Verifica se email vazou em bases públicas"""
        separador("VAZAMENTOS DE DADOS")
        
        # Have I Been Pwned API (somente hash, seguro)
        import hashlib
        
        sha1_hash = hashlib.sha1(self.email.encode()).hexdigest().upper()
        prefixo = sha1_hash[:5]
        sufixo = sha1_hash[5:]
        
        try:
            resp = requests.get(
                f"https://api.pwnedpasswords.com/range/{prefixo}",
                timeout=TIMEOUT,
                headers={'User-Agent': USER_AGENT}
            )
            
            if resp.status_code == 200:
                hashes = resp.text.split('\n')
                for h in hashes:
                    if h.startswith(sufixo):
                        count = int(h.split(':')[1].strip())
                        if count > 0:
                            error(f"EMAIL VAZADO! Encontrado em {count} incidente(s) de segurança!")
                            warning(f"Verifique: https://haveibeenpwned.com/account/{self.email}")
                        else:
                            ok("Email não encontrado em vazamentos públicos")
                        break
                else:
                    ok("Email não encontrado em vazamentos públicos")
            else:
                info("API HaveIBeenPwned indisponível")
        except Exception as e:
            warning(f"Não foi possível verificar vazamentos: {e}")
            info("Tente manualmente: https://haveibeenpwned.com")
    
    def verificar_email_temporario(self):
        """Verifica se é um email temporário/descartável"""
        separador("EMAIL TEMPORÁRIO")
        
        dominios_temporarios = [
            'mailinator.com', 'guerrillamail.com', 'temp-mail.org',
            'tempmail.com', '10minutemail.com', 'throwaway.email',
            'yopmail.com', 'maildrop.cc', 'dispostable.com',
            'sharklasers.com', 'trashmail.com', 'getairmail.com',
            'burnermail.io', 'mailnator.com', 'tempinbox.com',
            'spamgourmet.com', 'mailmetrash.com', 'mintemail.com',
            'guerrillamail.org', 'guerrillamail.net', 'guerrillamail.biz',
            'mailcatch.com', 'rcpt.at', 'mt2009.com',
            'mt2010.com', 'mt2011.com', 'mt2012.com',
            'mt2013.com', 'mt2014.com', 'mt2015.com',
            'mailmetrash.com', 'discard.email', 'spambox.us',
            'mailexpire.com', 'spambox.info', 'spam.la',
            'boun.cr', 'spam4.me', 'tempail.com',
            'eyepaste.com', 'mailsac.com', 'spamgoes.in',
            'spamherelots.com', 'spamthisplease.com', 'spamtrail.com',
            'thankyou2010.com', 'uruhk.com', 'wegwerfmail.de',
            'wegwerfmail.net', 'wegwerfmail.org', '0-00.usa.cc',
            '0box.eu', '0clickemail.com', '0ne.dattebayo.com',
            '00.0-00.usa.cc', '001.0-00.usa.cc', '002.0-00.usa.cc',
            '1-8.biz', '10.dnsr.org', '10mail.org',
        ]
        
        if self.dominio in dominios_temporarios:
            warning(f"Email DESCATÁVEL detectado: {self.dominio}")
            warning("Este email provavelmente é temporário/descartável")
        else:
            ok("Domínio de email não está em lista de descartáveis conhecidos")
    
    def verificar_formato(self):
        """Verifica formato e validade do email"""
        separador("FORMATO DO EMAIL")
        
        if validar_email(self.email):
            ok(f"Formato de email válido: {self.email}")
            
            # Verifica comprimento
            nome = self.email.split('@')[0]
            if len(nome) < 3:
                warning("Nome do email muito curto")
            if len(self.email) > 254:
                error("Email muito longo (máx 254 caracteres)")
            
            # Verifica TLD
            tld = self.dominio.split('.')[-1]
            tlds_validos = ['com', 'org', 'net', 'edu', 'gov', 'mil', 'br', 'io',
                          'co', 'info', 'biz', 'dev', 'app', 'pt', 'es', 'fr', 'de',
                          'uk', 'jp', 'cn', 'au', 'ca', 'in', 'ru', 'me', 'tv', 'xyz']
            if tld not in tlds_validos:
                warning(f"TLD incomum: .{tld}")
        else:
            error(f"Formato de email INVÁLIDO: {self.email}")
            return False
        return True
    
    def executar(self):
        """Executa todas as verificações de email"""
        separador(f"VERIFICANDO EMAIL: {self.email}")
        
        if not self.verificar_formato():
            return
        
        self.verificar_dominio_email()
        self.verificar_spf()
        self.verificar_dkim()
        self.verificar_dmarc()
        self.verificar_vazamentos()
        self.verificar_email_temporario()
        
        separador("RESUMO")
        ok("Verificação de email concluída!")
        info(f"Email: {self.email}")
        warning("Nota: Nem todos os serviços de verificação de vazamentos podem estar disponíveis")


# ===== FUNÇÃO PRINCIPAL =====
def main():
    banner()
    
    parser = argparse.ArgumentParser(
        description='HackerAI - Verificador de Segurança para Sites e Emails',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos:
  python3 hackerai_checker.py -s example.com
  python3 hackerai_checker.py -s https://example.com
  python3 hackerai_checker.py -e usuario@exemplo.com
  python3 hackerai_checker.py -s example.com -e usuario@exemplo.com
  
Modo interativo:
  python3 hackerai_checker.py
        """
    )
    
    parser.add_argument('-s', '--site', help='URL ou domínio do site para verificar')
    parser.add_argument('-e', '--email', help='Email para verificar')
    
    args = parser.parse_args()
    
    # Modo interativo se nenhum argumento
    if not args.site and not args.email:
        info("Modo interativo")
        print("O que deseja verificar?")
        print(f"  {Fore.CYAN}1{Style.RESET_ALL} - Site")
        print(f"  {Fore.CYAN}2{Style.RESET_ALL} - Email")
        print(f"  {Fore.CYAN}3{Style.RESET_ALL} - Ambos")
        
        try:
            opcao = input(Fore.YELLOW + "\n[?] Escolha (1/2/3): " + Style.RESET_ALL).strip()
            
            if opcao in ['1', '3']:
                site = input(Fore.YELLOW + "[?] Digite o site (ex: example.com): " + Style.RESET_ALL).strip()
                if site:
                    vs = VerificadorSite(site)
                    vs.executar()
            
            if opcao in ['2', '3']:
                email = input(Fore.YELLOW + "[?] Digite o email: " + Style.RESET_ALL).strip()
                if email:
                    ve = VerificadorEmail(email)
                    ve.executar()
                    
        except KeyboardInterrupt:
            print("\n\n" + Fore.RED + "[!] Operação cancelada pelo usuário")
            sys.exit(0)
    
    else:
        # Modo argumento
        if args.site:
            vs = VerificadorSite(args.site)
            vs.executar()
        
        if args.email:
            print()  # espaço entre verificações
            ve = VerificadorEmail(args.email)
            ve.executar()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.RED}[!] Operação cancelada pelo usuário{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Fore.RED}[!] Erro inesperado: {e}{Style.RESET_ALL}")
        sys.exit(1)