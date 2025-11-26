from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import random

def pkcs7_pad(data, block_size=16):
    padding_len = block_size - len(data) % block_size
    return data + bytes([padding_len] * padding_len)

def encryption_oracle(plaintext):
    key = get_random_bytes(16)
    prefix = get_random_bytes(random.randint(5, 10))
    suffix = get_random_bytes(random.randint(5, 10))
    data = pkcs7_pad(prefix + plaintext + suffix)
    
    if random.randint(0, 1):
        cipher = AES.new(key, AES.MODE_ECB)
        return cipher.encrypt(data), 'ECB'
    else:
        iv = get_random_bytes(16)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return cipher.encrypt(data), 'CBC'

def detect_mode(ciphertext):
    blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
    return 'ECB' if len(blocks) != len(set(blocks)) else 'CBC'

# 用户输入
user_input = input("请输入要加密的文本: ")
plaintext = user_input.encode()

# 加密并检测
ciphertext, actual_mode = encryption_oracle(plaintext)
detected_mode = detect_mode(ciphertext)

print(f"\n加密模式: {actual_mode}")
print(f"检测结果: {detected_mode}")
print(f"检测{'正确' if actual_mode == detected_mode else '错误'}")