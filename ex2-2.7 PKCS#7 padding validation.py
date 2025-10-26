def validate_and_strip_pkcs7(padded_data):
    """
    验证PKCS#7填充并去除填充
    
    参数:
    padded_data -- 已填充的字节数据
    
    返回:
    去除填充后的原始数据
    
    异常:
    ValueError - 当填充无效时抛出
    """
    if not padded_data:
        raise ValueError("数据不能为空")
    
    # 获取最后一个字节的值，即预期的填充长度
    padding_length = padded_data[-1]
    
    # 检查填充长度是否有效
    if padding_length == 0 or padding_length > len(padded_data):
        raise ValueError(f"无效的填充长度: {padding_length}")
    
    # 检查所有填充字节是否都等于填充长度
    expected_padding = bytes([padding_length] * padding_length)
    actual_padding = padded_data[-padding_length:]
    
    if actual_padding != expected_padding:
        raise ValueError(f"无效的填充字节: 期望 {expected_padding}, 实际 {actual_padding}")
    
    # 返回去除填充后的数据
    return padded_data[:-padding_length]

def test_pkcs7_validation():
    """测试PKCS#7填充验证功能"""
    
    test_cases = [
        # (测试数据, 是否应该有效, 期望结果/错误信息)
        (b"ICE ICE BABY\x04\x04\x04\x04", True, b"ICE ICE BABY"),
        (b"ICE ICE BABY\x05\x05\x05\x05", False, "无效的填充字节"),
        (b"ICE ICE BABY\x01\x02\x03\x04", False, "无效的填充字节"),
        (b"HELLO\x03\x03\x03", True, b"HELLO"),
        (b"TEST\x04\x04\x04\x04", True, b"TEST"),
        (b"SHORT\x01", True, b"SHORT"),
        (b"", False, "数据不能为空"),
        (b"\x10" * 16, True, b""),  # 正好一个完整块的填充
        (b"A" * 15 + b"\x01", True, b"A" * 15),
        (b"INVALID\x00", False, "无效的填充长度"),  # 填充长度不能为0
        (b"TOO_SHORT\x0A", False, "无效的填充长度"),  # 填充长度大于数据长度
    ]
    
    print("PKCS#7 填充验证测试")
    print("=" * 50)
    
    for i, (test_data, should_be_valid, expected) in enumerate(test_cases, 1):
        print(f"\n测试用例 {i}: {test_data}")
        print(f"十六进制: {test_data.hex()}")
        
        try:
            result = validate_and_strip_pkcs7(test_data)
            
            if should_be_valid:
                print(f"✅ 验证通过")
                print(f"   去除填充后: {result}")
                print(f"   期望: {expected}")
                print(f"   匹配: {result == expected}")
            else:
                print(f"❌ 测试失败: 应该抛出异常但通过了")
                print(f"   结果: {result}")
                
        except ValueError as e:
            if not should_be_valid:
                print(f"✅ 正确抛出异常: {e}")
                if isinstance(expected, str) and expected in str(e):
                    print(f"   异常消息符合预期")
            else:
                print(f"❌ 测试失败: 不应该抛出异常但抛出了")
                print(f"   异常: {e}")

def interactive_test():
    """交互式测试函数"""
    print("\n" + "=" * 50)
    print("交互式 PKCS#7 填充验证")
    print("=" * 50)
    
    while True:
        try:
            user_input = input("\n请输入要验证的十六进制数据 (或输入 'quit' 退出): ").strip()
            
            if user_input.lower() == 'quit':
                break
                
            if not user_input:
                continue
                
            # 将十六进制字符串转换为字节
            try:
                data = bytes.fromhex(user_input)
            except ValueError:
                print("❌ 无效的十六进制格式")
                continue
                
            print(f"输入数据: {data}")
            print(f"可读格式: {bytes_to_readable(data)}")
            
            try:
                result = validate_and_strip_pkcs7(data)
                print(f"✅ 填充有效!")
                print(f"去除填充后: {result}")
                print(f"可读格式: {bytes_to_readable(result)}")
                
            except ValueError as e:
                print(f"❌ 填充无效: {e}")
                
        except KeyboardInterrupt:
            print("\n\n再见!")
            break
        except Exception as e:
            print(f"发生错误: {e}")

def bytes_to_readable(b):
    """将字节数据转换为可读格式"""
    result = []
    for byte in b:
        if 32 <= byte <= 126:  # 可打印ASCII字符
            result.append(chr(byte))
        else:
            result.append(f"\\x{byte:02x}")
    return "".join(result)

def detailed_analysis():
    """详细分析测试用例"""
    print("\n" + "=" * 50)
    print("详细分析")
    print("=" * 50)
    
    cases = [
        (b"ICE ICE BABY\x04\x04\x04\x04", "有效案例"),
        (b"ICE ICE BABY\x05\x05\x05\x05", "无效填充值"),
        (b"ICE ICE BABY\x01\x02\x03\x04", "不一致填充"),
    ]
    
    for data, description in cases:
        print(f"\n分析: {description}")
        print(f"数据: {bytes_to_readable(data)}")
        print(f"十六进制: {data.hex()}")
        print(f"长度: {len(data)} 字节")
        
        if len(data) > 0:
            last_byte = data[-1]
            print(f"最后一个字节: 0x{last_byte:02x} ({last_byte})")
            print(f"预期的填充: {bytes([last_byte] * last_byte)}")
            print(f"实际的填充: {data[-last_byte:]}")
        
        try:
            result = validate_and_strip_pkcs7(data)
            print(f"✅ 结果: {bytes_to_readable(result)}")
        except ValueError as e:
            print(f"❌ 错误: {e}")

if __name__ == "__main__":
    # 运行测试
    test_pkcs7_validation()
    detailed_analysis()
    interactive_test()