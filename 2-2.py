from Crypto.Cipher import AES
import base64

# 读取base64编码的文件
with open(r'C:\Users\惠丹婷\.vscode\密码实验\实验二\2-2\2-2.txt', 'r') as f:
    data = base64.b64decode(f.read())

# 解密
cipher = AES.new(b"YELLOW SUBMARINE", AES.MODE_CBC, b"\x00"*16)
plaintext = cipher.decrypt(data)

# 移除PKCS7填充
padding_len = plaintext[-1]
plaintext = plaintext[:-padding_len]

print(plaintext.decode('utf-8'))