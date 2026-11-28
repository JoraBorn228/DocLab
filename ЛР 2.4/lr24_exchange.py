from pathlib import Path
import sys,secrets,hashlib,hmac,json,math

root=Path(r'C:\Users\NIKITA\Desktop\Папочки\Третий курс')
course=root/'Технологии защищённого документооборота'
folder=course/'Не готовая лаба'/'ЛР 2.4'
sys.path.insert(0,str(folder))
sys.path.insert(1,str(course/'Готовая лаба'/'ЛР 2.3'))
from mgm import selftest,encrypt,decrypt,pack,unpack

P=int('''FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB
9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718
3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF'''.replace('\n',''),16)
G=2
assert P.bit_length()==2048
def pair():
 x=secrets.randbelow(P-3)+2
 return x,pow(G,x,P)
def kdf(shared,context):
 raw=shared.to_bytes(256,'big')
 prk=hmac.new(context,raw,hashlib.sha256).digest()
 return hmac.new(prk,b'MGM Kuznechik LR2.4\x01',hashlib.sha256).digest()
def iv():return bytes([secrets.randbits(7)])+secrets.token_bytes(15)
def elgamal_encrypt(m,y):
 k=secrets.randbelow(P-3)+2
 return pow(G,k,P),m*pow(y,k,P)%P
def elgamal_decrypt(c1,c2,x):return c2*pow(pow(c1,x,P),-1,P)%P
def sign(data,x):
 h=int.from_bytes(hashlib.sha256(data).digest(),'big')
 while True:
  k=secrets.randbelow(P-3)+2
  if math.gcd(k,P-1)==1:break
 a=pow(G,k,P);b=(h-x*a)*pow(k,-1,P-1)%(P-1)
 return a,b
def verify(data,sig,y):
 a,b=sig
 if not (1<=a<P and 0<=b<P-1):return False
 h=int.from_bytes(hashlib.sha256(data).digest(),'big')
 return pow(G,h,P)==pow(y,a,P)*pow(a,b,P)%P

selftest()
doc=(course/'Готовая лаба'/'ЛР 2.1'/'Открытый документ — учебный приказ № 67К4.docx').read_bytes()
(folder/'Открытый документ — учебный приказ № 67К4.docx').write_bytes(doc)
aad='ЛР 2.4; вариант 19; приказ № 67К4; учебный макет; Сергеев Н. А. и виртуальный партнёр.\n'.encode()
(folder/'Открытые данные обмена.txt').write_bytes(aad)

# Обмен Диффи — Хеллмана: один и тот же секрет выводится с обеих сторон.
xa,ya=pair();xb,yb=pair()
sa=pow(yb,xa,P);sb=pow(ya,xb,P);assert sa==sb
dhkey=kdf(sa,b'LR2.4-DH-MGM')
vi=iv();c,t=encrypt(doc,aad,dhkey,vi)
dhblob=pack(vi,aad,c,t)
assert decrypt(*unpack(dhblob)[2:3],aad,t,dhkey,vi)==doc
(folder/'Документ после обмена Диффи — Хеллмана.mgm').write_bytes(dhblob)

# Две отдельные пары Эль-Гамаля. Секретный ключ автора создаёт подпись,
# а открытый ключ получателя позволяет зашифровать случайный сеансовый ключ.
xs,ys=pair();xp,yp=pair()
signature=sign(doc,xs)
assert verify(doc,signature,ys)
assert not verify(doc+b'!',signature,ys)
assert not verify(doc,signature,yp)
m=int.from_bytes(secrets.token_bytes(32),'big')
e1,e2=elgamal_encrypt(m,yp)
assert elgamal_decrypt(e1,e2,xp)==m
ekey=kdf(m,b'LR2.4-ElGamal-MGM')
vi2=iv();c2,t2=encrypt(doc,aad,ekey,vi2)
egblob=pack(vi2,aad,c2,t2)
assert decrypt(c2,aad,t2,kdf(elgamal_decrypt(e1,e2,xp),b'LR2.4-ElGamal-MGM'),vi2)==doc
(folder/'Документ для виртуального партнёра.mgm').write_bytes(egblob)

pub={'group':'RFC 3526 MODP group 14','p_hex':format(P,'x'),'g':G,'dh_author_public_hex':format(ya,'x'),'dh_partner_public_hex':format(yb,'x'),'elgamal_author_public_hex':format(ys,'x'),'elgamal_partner_public_hex':format(yp,'x'),'elgamal_wrapped_session_key':[format(e1,'x'),format(e2,'x')],'signature':[format(signature[0],'x'),format(signature[1],'x')],'document_sha256':hashlib.sha256(doc).hexdigest(),'dh_package_sha256':hashlib.sha256(dhblob).hexdigest(),'elgamal_package_sha256':hashlib.sha256(egblob).hexdigest()}
(folder/'Публичные параметры и подпись.json').write_text(json.dumps(pub,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
private={'dh_author_secret_hex':format(xa,'x'),'dh_partner_secret_hex':format(xb,'x'),'elgamal_author_secret_hex':format(xs,'x'),'elgamal_partner_secret_hex':format(xp,'x'),'dh_shared_secret_hex':format(sa,'x'),'elgamal_session_key_integer_hex':format(m,'x')}
(folder/'Учебные секретные значения.json').write_text(json.dumps(private,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
lines=['ЛР 2.4. Протокол обмена и шифрования','Учебная группа: RFC 3526 MODP group 14, 2048 бит, g=2.','Документ: учебный приказ № 67К4, вариант 19.','SHA-256 DOCX: '+pub['document_sha256'],'','Диффи — Хеллман: общий секрет у двух сторон совпал.','Выведенный из секрета ключ MGM использован для шифрования DOCX.','IV: '+vi.hex(),'Имитовставка: '+t.hex(),'Проверка и восстановление DOCX у виртуального партнёра: успешно.','','Эль-Гамаль: созданы две пары ключей, открытые части обменены.','Подпись документа секретным ключом автора: проверена его открытым ключом.','Изменённый документ с этой подписью: отклонён.','Проверка подписи ключом партнёра: отклонена.','Случайный сеансовый ключ зашифрован открытым ключом партнёра и восстановлен им.','DOCX зашифрован сеансовым ключом в MGM и восстановлен без изменений.','IV: '+vi2.hex(),'Имитовставка: '+t2.hex(),'','Ограничение: оба участника смоделированы на одном компьютере; секреты сохранены только для воспроизводимости опыта.','Лекция 9 отсутствует в доступных материалах.']
(folder/'Результаты обмена.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print('\n'.join(lines))
