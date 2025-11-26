from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY = get_random_bytes(16)

def parse_kv(cookie):
    pairs = [pair for pair in cookie.split('&') if '=' in pair]
    return dict(pair.split('=') for pair in pairs)

def profile_for(email):
    email = email.replace('&', '').replace('=', '')
    return f"email={email}&uid=10&role=user"

def encrypt_profile(email):
    profile = profile_for(email)
    data = profile.encode()
    padding_len = 16 - len(data) % 16
    data += bytes([padding_len] * padding_len)
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(data)

def decrypt_and_parse(ciphertext):
    cipher = AES.new(KEY, AES.MODE_ECB)
    data = cipher.decrypt(ciphertext)
    # 移除填充
    padding_len = data[-1]
    data = data[:-padding_len]
    # 解码并清理
    text = data.decode('utf-8', errors='ignore').strip()
    return parse_kv(text)

# 基本功能演示
print("=== 基本功能演示 ===")
email = input("请输入邮箱: ")
profile = profile_for(email)
encrypted = encrypt_profile(email)
decrypted = decrypt_and_parse(encrypted)
print(f"生成的profile: {profile}")
print(f"解析结果: {decrypted}")

# ECB剪切粘贴攻击
print("\n=== ECB剪切粘贴攻击 ===")
# 精确计算：email=AAAAAAAAAAadmin -> 第二个块包含"admin"
block1 = encrypt_profile("A" * 10 + "admin")[16:32]

# email=AAAAAAAAAAAAA&uid=10&role= -> 前两个块
block2 = encrypt_profile("A" * 13)[:32]

# 组合：前两个块 + 包含"admin"的块
admin_cipher = block2 + block1
admin_profile = decrypt_and_parse(admin_cipher)

print(f"攻击结果: {admin_profile}")
print(f"role是否为admin: {admin_profile.get('role') == 'admin'}")