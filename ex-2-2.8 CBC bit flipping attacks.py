from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os
import re

class CBCBitFlippingAttack:
    def __init__(self):
        # 生成随机AES密钥
        self.key = os.urandom(16)
        self.backend = default_backend()
    
    def pkcs7_pad(self, data, block_size=16):
        """PKCS#7填充"""
        padding_length = block_size - (len(data) % block_size)
        if padding_length == 0:
            padding_length = block_size
        padding = bytes([padding_length] * padding_length)
        return data + padding
    
    def pkcs7_unpad(self, data):
        """PKCS#7去除填充"""
        padding_length = data[-1]
        if padding_length > len(data):
            raise ValueError("Invalid padding")
        for i in range(1, padding_length + 1):
            if data[-i] != padding_length:
                raise ValueError("Invalid padding")
        return data[:-padding_length]
    
    def encrypt(self, user_data):
        """
        第一个函数：加密用户数据
        
        在用户数据前后添加固定字符串，并对特殊字符进行转义
        """
        # 转义特殊字符
        user_data = user_data.replace(';', '%3B').replace('=', '%3D')
        
        # 构建完整字符串
        prefix = "comment1=cooking%20MCs;userdata="
        suffix = ";comment2=%20like%20a%20pound%20of%20bacon"
        plaintext = prefix + user_data + suffix
        
        # 转换为字节并填充
        plaintext_bytes = plaintext.encode('utf-8')
        padded_plaintext = self.pkcs7_pad(plaintext_bytes)
        
        # 生成随机IV并加密
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
        
        return iv + ciphertext
    
    def decrypt_and_check_admin(self, ciphertext):
        """
        第二个函数：解密并检查admin权限
        
        返回True如果找到";admin=true;"，否则False
        """
        # 提取IV和解密
        iv = ciphertext[:16]
        actual_ciphertext = ciphertext[16:]
        
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv), backend=self.backend)
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()
        
        try:
            # 尝试去除填充
            plaintext_bytes = self.pkcs7_unpad(padded_plaintext)
            plaintext = plaintext_bytes.decode('utf-8', errors='replace')
            
            # 检查是否包含admin=true
            return ";admin=true;" in plaintext
            
        except (ValueError, UnicodeDecodeError):
            # 如果解密或去除填充失败，返回False
            return False
    
    def bit_flip_attack(self, original_ciphertext):
        """
        实施CBC位翻转攻击
        
        通过修改密文来注入";admin=true;"而不需要密钥
        """
        # 将密文分割成块（IV + 密文块）
        blocks = [original_ciphertext[i:i+16] for i in range(0, len(original_ciphertext), 16)]
        
        # 我们需要在用户数据部分注入";admin=true;"
        # 首先确定用户数据在哪个块中
        prefix = "comment1=cooking%20MCs;userdata="
        prefix_blocks = len(prefix.encode('utf-8')) // 16 + 1
        
        # 假设我们在第二个用户数据块中注入（实际情况可能需要调整）
        target_block_index = prefix_blocks
        
        # 我们想要的目标明文：包含";admin=true;"
        target_plaintext = ";admin=true;"
        
        # 前一个密文块（用于CBC模式的XOR操作）
        previous_cipher_block = blocks[target_block_index - 1]
        
        # 当前我们有的明文（经过转义的）
        # 假设用户输入了"AAAAAAAAAAAAAAA"（16个A）来占据一个完整块
        current_plaintext = "A" * 16
        current_plaintext_bytes = current_plaintext.encode('utf-8')
        
        # 计算需要修改的前一个密文块
        modified_previous_block = bytearray(previous_cipher_block)
        
        for i in range(len(target_plaintext)):
            # CBC模式解密公式：P_i = D(C_i) XOR C_{i-1}
            # 要修改P_i，我们需要修改C_{i-1}
            # 修改后的C_{i-1} = original_C_{i-1} XOR original_P_i XOR target_P_i
            
            original_byte = current_plaintext_bytes[i]
            target_byte = ord(target_plaintext[i])
            modified_previous_block[i] ^= original_byte ^ target_byte
        
        # 更新前一个密文块
        blocks[target_block_index - 1] = bytes(modified_previous_block)
        
        # 重新组合密文
        modified_ciphertext = b''.join(blocks)
        
        return modified_ciphertext

def demonstrate_attack():
    """演示完整的CBC位翻转攻击"""
    print("CBC位翻转攻击演示")
    print("=" * 50)
    
    # 创建攻击实例
    attack = CBCBitFlippingAttack()
    
    # 步骤1：正常加密用户数据
    print("步骤1: 正常加密用户数据")
    user_input = "A" * 16  # 16个'A'占据一个完整块
    original_ciphertext = attack.encrypt(user_input)
    print(f"用户输入: {user_input}")
    print(f"原始密文长度: {len(original_ciphertext)} 字节")
    
    # 步骤2：检查原始解密结果
    print("\n步骤2: 检查原始解密结果")
    original_has_admin = attack.decrypt_and_check_admin(original_ciphertext)
    print(f"原始密文包含admin=true: {original_has_admin}")
    
    # 步骤3：实施位翻转攻击
    print("\n步骤3: 实施位翻转攻击")
    modified_ciphertext = attack.bit_flip_attack(original_ciphertext)
    print(f"修改后的密文长度: {len(modified_ciphertext)} 字节")
    
    # 步骤4：检查攻击结果
    print("\n步骤4: 检查攻击结果")
    modified_has_admin = attack.decrypt_and_check_admin(modified_ciphertext)
    print(f"修改后的密文包含admin=true: {modified_has_admin}")
    
    if modified_has_admin:
        print("🎉 攻击成功！成功注入了admin权限")
    else:
        print("❌ 攻击失败")
    
    return modified_has_admin

def advanced_attack_with_analysis():
    """带详细分析的进阶攻击"""
    print("\n" + "=" * 50)
    print("进阶攻击与详细分析")
    print("=" * 50)
    
    attack = CBCBitFlippingAttack()
    
    # 使用更精确的用户输入来控制块对齐
    prefix = "comment1=cooking%20MCs;userdata="
    prefix_len = len(prefix)
    padding_needed = 16 - (prefix_len % 16)
    
    # 计算需要多少用户输入来使目标数据对齐到块边界
    user_input_len = 16 - padding_needed
    user_input = "A" * user_input_len + "B" * 16  # 两个块：对齐块 + 目标块
    
    print(f"前缀长度: {prefix_len} 字节")
    print(f"需要填充: {padding_needed} 字节使前缀对齐")
    print(f"用户输入: {user_input} (长度: {len(user_input)})")
    
    # 加密
    ciphertext = attack.encrypt(user_input)
    blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
    
    print(f"\n密文块数量: {len(blocks)}")
    for i, block in enumerate(blocks):
        print(f"块 {i}: {block.hex()[:32]}...")
    
    # 确定目标块
    target_block_index = (prefix_len + user_input_len) // 16 + 1
    print(f"\n目标块索引: {target_block_index}")
    
    # 实施攻击
    previous_block = bytearray(blocks[target_block_index - 1])
    target_plaintext = ";admin=true;xxxx"  # 填充到16字节
    
    for i in range(len(";admin=true;")):
        # 修改前一个密文块来影响当前明文块
        previous_block[i] ^= ord('B') ^ ord(target_plaintext[i])
    
    blocks[target_block_index - 1] = bytes(previous_block)
    modified_ciphertext = b''.join(blocks)
    
    # 验证攻击
    result = attack.decrypt_and_check_admin(modified_ciphertext)
    print(f"\n攻击结果: {result}")
    
    return result

def manual_bit_flip_example():
    """手动位翻转示例"""
    print("\n" + "=" * 50)
    print("手动位翻转示例")
    print("=" * 50)
    
    attack = CBCBitFlippingAttack()
    
    # 简单示例：将用户输入中的字符转换为admin标记
    user_input = "xadminxtruex"  # 使用x作为占位符
    ciphertext = attack.encrypt(user_input)
    
    print(f"原始用户输入: {user_input}")
    print(f"原始admin检查: {attack.decrypt_and_check_admin(ciphertext)}")
    
    # 手动修改密文来将x替换为;
    blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
    
    # 假设用户数据在第二个块开始
    if len(blocks) > 1:
        previous_block = bytearray(blocks[1])  # 修改前一个块来影响当前块
        
        # 将x替换为;
        # 在CBC中：P_i = D(C_i) XOR C_{i-1}
        # 要修改P_i中的字节，我们修改C_{i-1}中的对应字节
        for i, char in enumerate(user_input):
            if char == 'x':
                # 计算需要翻转的位
                block_index = (i // 16) + 1
                position_in_block = i % 16
                
                if block_index < len(blocks):
                    prev_block = bytearray(blocks[block_index - 1])
                    # 翻转位来将'x' (0x78) 变为 ';' (0x3b)
                    prev_block[position_in_block] ^= 0x78 ^ 0x3b
                    blocks[block_index - 1] = bytes(prev_block)
        
        modified_ciphertext = b''.join(blocks)
        print(f"修改后admin检查: {attack.decrypt_and_check_admin(modified_ciphertext)}")

if __name__ == "__main__":
    # 运行演示
    success = demonstrate_attack()
    
    if success:
        print("\n" + "=" * 50)
        print("攻击原理说明")
        print("=" * 50)
        print("""
CBC位翻转攻击原理：
1. 在CBC模式中，解密公式为：P_i = D(C_i) XOR C_{i-1}
2. 如果我们修改密文块 C_{i-1}，会影响明文块 P_i
3. 具体来说：P_i_mod = D(C_i) XOR C_{i-1}_mod
4. 因此：P_i_mod = P_i XOR C_{i-1} XOR C_{i-1}_mod
5. 通过精心构造 C_{i-1}_mod，我们可以控制 P_i 的内容

在这个攻击中：
- 我们无法直接修改密文块对应的明文（需要密钥）
- 但我们可以修改前一个密文块来影响当前明文的解密结果
- 这允许我们注入恶意内容（如admin权限标记）而不需要密钥
        """)
    
    # 运行进阶攻击
    advanced_attack_with_analysis()
    
    # 运行手动示例
    manual_bit_flip_example()