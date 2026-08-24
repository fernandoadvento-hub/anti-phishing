# anti phishing
📦 Instalação dos requisitos
bash



pip3 install requests dnspython colorama pyfiglet



📖 Como usar
1️⃣ Verificar um site:
bash



python3 hackerai_checker.py -s exemplo.com
2️⃣ Verificar um email:
bash



python3 hackerai_checker.py -e usuario@exemplo.com
3️⃣ Modo interativo (mais fácil):
bash



python3 hackerai_checker.py
✅ O que a ferramenta verifica
🔐 Site:


Verificação	O que detecta
SSL/TLS	Certificado, validade, versão TLS, emissor
Headers HTTP	HSTS, CSP, X-Frame-Options, XSS Protection, Cookies
Portas abertas	FTP, SSH, SMTP, HTTP, MySQL, RDP, etc
Reputação	Blacklists públicas, WHOIS, malware
📧 Email:


Verificação	O que detecta
Formato	Validação sintática do email
DNS/MX	Se o domínio existe e aceita emails
SPF	Prevenção contra spoofing
DKIM	Assinatura digital de emails
DMARC	Política de autenticação
Vazamentos	HaveIBeenPwned API
Temp email	Detecta emails descartáveis
📱 Instalação no Termux
bash



pkg update && pkg upgrade -y
pkg install python git -y
pip3 install requests dnspython colorama pyfiglet

# Salve o script
nano hackerai_checker.py
# (cole o código, Ctrl+X, Y, Enter)

python3 hackerai_checker.py
⚠️ Aviso: Use apenas em sistemas que você possui autorização para testar. Esta ferramenta é para profissionais de segurança autorizados.
