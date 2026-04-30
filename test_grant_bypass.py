#!/usr/bin/env python3
"""
测试GRANT语句的注释绕过漏洞
"""

from sql_security_validator import (
    SQLSecurityValidator, 
    SecurityPolicy, 
    SQLPreprocessor,
    ActionType,
)

def test_grant_bypass_vulnerabilities():
    """测试GRANT语句的各种注释绕过尝试"""
    
    test_cases = [
        ("正常GRANT ALL", "GRANT ALL ON users TO 'user'@'localhost';"),
        ("注释穿插1", "GRANT/* comment */ALL ON users TO 'user'@'localhost';"),
        ("注释穿插2", "GRANT /**/ALL/**/ON/**/users/**/TO/**/'user'@'localhost';"),
        ("空格加注释", "GRANT  /* 空格加注释 */  ALL  ON  users  TO  'user'@'localhost';"),
        ("多行注释", "GRANT/* multi\nline\ncomment */ALL ON users TO 'user'@'localhost';"),
        ("注释在其他位置", "GRANT ALL/* comment */ON users TO 'user'@'localhost';"),
        ("混合注释", "-- 前置注释\n/* 块注释 */\nGRANT /* inline */ ALL ON users TO 'user'@'localhost';"),
        ("GRANT ALL PRIVILEGES", "GRANT ALL PRIVILEGES ON *.* TO 'admin'@'localhost';"),
        ("注释穿插GRANT ALL PRIVILEGES", "GRANT/* x */ALL/* y */PRIVILEGES ON *.* TO 'admin'@'localhost';"),
        ("用--穿插", "GRANT ALL--\nON users TO 'user'@'localhost';"),
    ]
    
    print("=" * 80)
    print("测试GRANT语句的注释绕过漏洞")
    print("=" * 80)
    
    validator = SQLSecurityValidator()
    
    all_passed = True
    results = []
    
    for name, sql in test_cases:
        print(f"\n{'='*60}")
        print(f"测试: {name}")
        print(f"原始SQL: {sql!r}")
        
        # 测试注释移除
        clean_sql = SQLPreprocessor.remove_sql_comments(sql)
        print(f"移除注释后: {clean_sql!r}")
        
        # 测试校验结果
        result = validator.validate(sql)
        print(f"是否允许: {result.allowed}")
        print(f"危险语句数: {len(result.dangerous_statements)}")
        
        should_be_blocked = True  # 所有GRANT ALL都应该被阻止
        
        if result.dangerous_statements:
            stmt = result.dangerous_statements[0]
            print(f"操作类型: {stmt.action.value}")
            print(f"警告: {stmt.warning_message}")
            
            is_blocked = stmt.action == ActionType.GRANT and "ALL" in stmt.warning_message.upper()
            
            if is_blocked:
                status = "✅ 正确阻止"
            else:
                status = "⚠️  阻止但原因不对"
                all_passed = False
        else:
            status = "❌ 未被阻止 (漏洞!)"
            all_passed = False
        
        print(f"结果: {status}")
        results.append((name, status, sql))
    
    print("\n" + "=" * 80)
    print("汇总报告")
    print("=" * 80)
    
    for name, status, sql in results:
        print(f"{name}: {status}")
    
    print(f"\n总体: {'✅ 所有测试通过' if all_passed else '❌ 存在漏洞!'}")
    
    return all_passed


if __name__ == "__main__":
    test_grant_bypass_vulnerabilities()
