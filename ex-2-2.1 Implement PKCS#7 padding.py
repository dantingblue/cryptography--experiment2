def pkcs7_pad(data, block_size=16):
    """
    使用PKCS#7方案对数据进行填充
    
    参数:
    data -- 要填充的字节数据
    block_size -- 块大小（默认16字节）
    
    返回:
    填充后的字节数据
    """
    # 计算需要填充的字节数
    padding_length = block_size - (len(data) % block_size)
    
    # 如果数据长度正好是块大小的整数倍，需要填充整个块
    if padding_length == 0:
        padding_length = block_size
    
    # 创建填充字节（每个填充字节的值等于填充长度）
    padding = bytes([padding_length] * padding_length)
    
    # 返回填充后的数据
    return data + padding

def pkcs7_unpad(padded_data):
    """
    移除PKCS#7填充
    
    参数:
    padded_data -- 已填充的字节数据
    
    返回:
    移除填充后的原始数据
    """
    # 获取最后一个字节的值，即填充长度
    padding_length = padded_data[-1]
    
    # 验证填充是否有效
    if padding_length > len(padded_data):
        raise ValueError("无效的PKCS#7填充")
    
    # 检查所有填充字节是否都正确
    for i in range(1, padding_length + 1):
        if padded_data[-i] != padding_length:
            raise ValueError("无效的PKCS#7填充")
    
    # 返回移除填充后的数据
    return padded_data[:-padding_length]

def bytes_to_readable(b):
    """将字节数据转换为可读格式"""
    result = []
    for byte in b:
        if 32 <= byte <= 126:  # 可打印ASCII字符
            result.append(chr(byte))
        else:
            result.append(f"\\x{byte:02x}")
    return "".join(result)

def test_pkcs7():
    """测试PKCS#7填充功能"""
    
    # 测试用例1：原始示例
    print("测试1: 'YELLOW SUBMARINE' 填充到20字节")
    data = b"YELLOW SUBMARINE"
    padded = pkcs7_pad(data, 20)
    print(f"原始数据: {data}")
    print(f"填充后: {padded}")
    print(f"十六进制: {padded.hex()}")
    print(f"可读格式: {bytes_to_readable(padded)}")
    print()
    
    # 测试用例2：正好是块大小的情况
    print("测试2: 正好是块大小的情况")
    data = b"A" * 16
    padded = pkcs7_pad(data, 16)
    print(f"原始数据长度: {len(data)}")
    print(f"填充后长度: {len(padded)}")
    print(f"最后16个字节的值: {[padded[i] for i in range(-16, 0)]}")
    print()
    
    # 测试用例3：随机长度测试
    print("测试3: 不同长度的测试")
    for length in [5, 10, 15, 20]:
        data = b"X" * length
        padded = pkcs7_pad(data, 16)
        unpadded = pkcs7_unpad(padded)
        print(f"长度 {length:2d}: 原始={len(data)}, 填充后={len(padded)}, 验证={data == unpadded}")
    
    print()
    
    # 测试用例4：解填充测试
    print("测试4: 解填充验证")
    test_data = b"Hello, World!"
    padded_data = pkcs7_pad(test_data)
    unpadded_data = pkcs7_unpad(padded_data)
    print(f"原始: {test_data}")
    print(f"填充后: {bytes_to_readable(padded_data)}")
    print(f"解填充: {unpadded_data}")
    print(f"验证: {test_data == unpadded_data}")
    print()
    
    # 测试用例5：验证您的具体示例
    print("测试5: 验证题目示例")
    original = b"YELLOW SUBMARINE"
    expected = b"YELLOW SUBMARINE\x04\x04\x04\x04"
    result = pkcs7_pad(original, 20)
    print(f"原始: {bytes_to_readable(original)}")
    print(f"期望: {bytes_to_readable(expected)}")
    print(f"实际: {bytes_to_readable(result)}")
    print(f"匹配: {result == expected}")

if __name__ == "__main__":
    test_pkcs7()