"""Herramienta para actualizar los datos de la app desde el chat.

  python3 datos.py bajar  CONTRASEÑA   -> descifra data.bin en ./datos.json
  python3 datos.py subir  CONTRASEÑA   -> cifra ./datos.json en data.bin (después: git commit + push)

La contraseña es la del equipo; nunca se guarda en el repositorio.
"""
import sys, json, base64, secrets, datetime, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
accion, pw = sys.argv[1], sys.argv[2]
m = json.load(open(os.path.join(RAIZ, 'meta.json')))
k = AESGCM(PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=base64.b64decode(m['salt']), iterations=m['iter']).derive(pw.encode()))
local = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'datos.json')
if accion == 'bajar':
    b = open(os.path.join(RAIZ, 'data.bin'), 'rb').read()
    json.dump(json.loads(k.decrypt(b[:12], b[12:], None)), open(local, 'w'), ensure_ascii=False, indent=1)
    print('ok ->', local)
else:
    d = json.load(open(local))
    d['generado'] = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3))).strftime('%d/%m/%Y %H:%M')
    n = secrets.token_bytes(12)
    open(os.path.join(RAIZ, 'data.bin'), 'wb').write(n + k.encrypt(n, json.dumps(d, ensure_ascii=False).encode(), None))
    os.remove(local)
    print('ok, datos al', d['generado'])
