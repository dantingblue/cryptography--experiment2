from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

# 全局密钥
KEY = get_random_bytes(16)

def encryption_oracle(user_input):
    unknown_str = base64.b64decode(
        "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
        "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
        "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
        "YnkK"
    )
    data = user_input + unknown_str
    
    # PKCS7填充
    padding_len = 16 - len(data) % 16
    data += bytes([padding_len] * padding_len)
    
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(data)

def find_block_size():
    length = len(encryption_oracle(b''))
    for i in range(1, 100):
        new_length = len(encryption_oracle(b'A' * i))
        if new_length != length:
            return new_length - length
    return 16

def decrypt_unknown_string():
    block_size = find_block_size()
    unknown_len = len(encryption_oracle(b''))
    result = b''
    
    for i in range(unknown_len):
        # 构造短1字节的输入
        prefix = b'A' * (unknown_len - 1 - i)
        target = encryption_oracle(prefix)[:unknown_len]
        
        # 暴力破解下一个字节
        for byte in range(256):
            test = prefix + result + bytes([byte])
            if encryption_oracle(test)[:unknown_len] == target:
                result += bytes([byte])
                break
    
    return result

# 执行解密
decrypted = decrypt_unknown_string()
print(decrypted.decode('utf-8'))