#!/usr/bin/env python3
"""
SQL安全校验工具测试脚本
测试各种SQL语句的安全校验功能
"""

import unittest
from sql_security_validator import (
    SQLSecurityValidator,
    validate_sql,
    SQLStatement,
    ValidationResult,
    ActionType
)


class TestSQLSecurityValidator(unittest.TestCase):
    """SQL安全校验器测试类"""
    
    def setUp(self):
        """设置测试环境"""
        self.validator = SQLSecurityValidator()
    
    def test_safe_select_statement(self):
        """测试安全的SELECT语句"""
        sql = "SELECT * FROM users WHERE id = 1;"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertEqual(result.statements[0].action, ActionType.SELECT)
        self.assertIn("users", result.statements[0].objects)
    
    def test_safe_insert_statement(self):
        """测试安全的INSERT语句"""
        sql = "INSERT INTO users (name, email) VALUES ('John', 'john@example.com');"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertEqual(result.statements[0].action, ActionType.INSERT)
        self.assertIn("users", result.statements[0].objects)
    
    def test_safe_update_statement(self):
        """测试带WHERE子句的安全UPDATE语句"""
        sql = "UPDATE users SET name = 'Jane' WHERE id = 1;"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertEqual(result.statements[0].action, ActionType.UPDATE)
        self.assertTrue(result.statements[0].has_where)
    
    def test_dangerous_update_without_where(self):
        """测试不带WHERE子句的危险UPDATE语句"""
        sql = "UPDATE users SET status = 'active';"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertEqual(result.dangerous_statements[0].action, ActionType.UPDATE)
        self.assertFalse(result.dangerous_statements[0].has_where)
        self.assertIn("缺少WHERE限定条件", result.dangerous_statements[0].warning_message)
    
    def test_dangerous_delete_without_where(self):
        """测试不带WHERE子句的危险DELETE语句"""
        sql = "DELETE FROM users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertEqual(result.dangerous_statements[0].action, ActionType.DELETE)
        self.assertFalse(result.dangerous_statements[0].has_where)
        self.assertIn("缺少WHERE限定条件", result.dangerous_statements[0].warning_message)
    
    def test_safe_delete_with_where(self):
        """测试带WHERE子句的安全DELETE语句"""
        sql = "DELETE FROM users WHERE id = 1;"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertTrue(result.statements[0].has_where)
    
    def test_dangerous_drop_table(self):
        """测试危险的DROP TABLE语句"""
        sql = "DROP TABLE users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertEqual(result.dangerous_statements[0].action, ActionType.DROP)
        self.assertIn("drop", result.dangerous_statements[0].warning_message.lower())
        self.assertIn("不被允许", result.dangerous_statements[0].warning_message)
    
    def test_dangerous_grant_all(self):
        """测试危险的GRANT ALL语句"""
        sql = "GRANT ALL ON users TO 'user'@'localhost';"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertIn("GRANT ALL", result.dangerous_statements[0].warning_message)
    
    def test_safe_grant_select(self):
        """测试安全的GRANT SELECT语句"""
        sql = "GRANT SELECT ON users TO 'user'@'localhost';"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
    
    def test_dangerous_truncate_table(self):
        """测试危险的TRUNCATE TABLE语句"""
        sql = "TRUNCATE TABLE users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertEqual(result.dangerous_statements[0].action, ActionType.TRUNCATE)
    
    def test_safe_alter_table(self):
        """测试安全的ALTER TABLE语句"""
        sql = "ALTER TABLE users ADD COLUMN phone VARCHAR(20);"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertEqual(result.statements[0].action, ActionType.ALTER)
    
    def test_safe_create_table(self):
        """测试安全的CREATE TABLE语句"""
        sql = "CREATE TABLE new_users (id INT, name VARCHAR(100));"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(len(result.dangerous_statements), 0)
        self.assertEqual(result.statements[0].action, ActionType.CREATE)
    
    def test_multiple_statements_mixed(self):
        """测试混合多条SQL语句，包含危险语句"""
        sql = """
        SELECT * FROM users WHERE id = 1;
        DELETE FROM users;
        INSERT INTO orders (user_id, amount) VALUES (1, 100);
        UPDATE products SET stock = 10;
        DROP TABLE logs;
        SELECT * FROM orders;
        """
        
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 6)
        self.assertEqual(len(result.dangerous_statements), 3)
        
        # 检查危险语句类型
        dangerous_actions = [stmt.action for stmt in result.dangerous_statements]
        self.assertIn(ActionType.DELETE, dangerous_actions)
        self.assertIn(ActionType.UPDATE, dangerous_actions)
        self.assertIn(ActionType.DROP, dangerous_actions)


def run_comprehensive_test():
    """运行综合测试，包含至少10条不同的SQL语句"""
    print("=" * 80)
    print("SQL安全校验工具综合测试")
    print("=" * 80)
    print()
    
    # 综合测试SQL - 包含10条以上不同的SQL语句
    test_sql = """
    -- 1. 安全的SELECT语句
    SELECT * FROM users WHERE id = 1;
    
    -- 2. 危险的DELETE语句（不带WHERE）
    DELETE FROM users;
    
    -- 3. 安全的INSERT语句
    INSERT INTO products (name, price) VALUES ('Laptop', 999.99);
    
    -- 4. 危险的UPDATE语句（不带WHERE）
    UPDATE orders SET status = 'processed';
    
    -- 5. 安全的UPDATE语句（带WHERE）
    UPDATE users SET email = 'new@example.com' WHERE id = 5;
    
    -- 6. 危险的DROP TABLE语句
    DROP TABLE audit_logs;
    
    -- 7. 安全的CREATE TABLE语句
    CREATE TABLE new_features (id INT, description TEXT);
    
    -- 8. 危险的GRANT ALL语句
    GRANT ALL ON database.* TO 'admin'@'localhost';
    
    -- 9. 安全的GRANT语句
    GRANT SELECT ON reports TO 'analyst'@'localhost';
    
    -- 10. 危险的TRUNCATE语句
    TRUNCATE TABLE temp_data;
    
    -- 11. 安全的ALTER TABLE语句
    ALTER TABLE products ADD COLUMN category VARCHAR(50);
    
    -- 12. 安全的DELETE语句（带WHERE）
    DELETE FROM temp_data WHERE created_at < '2024-01-01';
    
    -- 13. 带JOIN的安全SELECT语句
    SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id WHERE u.id = 1;
    """
    
    print("测试SQL内容:")
    print("-" * 80)
    for i, line in enumerate(test_sql.strip().split('\n'), 1):
        print(f"{i:3}: {line}")
    print("-" * 80)
    print()
    
    # 执行校验
    print("执行安全校验...")
    result = validate_sql(test_sql)
    print()
    
    # 输出结果
    print("=" * 80)
    print("校验结果")
    print("=" * 80)
    print(f"是否允许执行: {'✅ 允许' if result.allowed else '❌ 阻止'}")
    print(f"总语句数: {len(result.statements)}")
    print(f"危险语句数: {len(result.dangerous_statements)}")
    print(f"摘要: {result.summary}")
    print()
    
    # 输出所有语句详情
    print("=" * 80)
    print("所有语句详情")
    print("=" * 80)
    for i, stmt in enumerate(result.statements, 1):
        status = "❌ 危险" if stmt.is_dangerous else "✅ 安全"
        print(f"\n语句 {i}: {status}")
        print(f"  操作类型: {stmt.action.value}")
        print(f"  操作对象: {', '.join(stmt.objects) if stmt.objects else '无'}")
        print(f"  有WHERE子句: {'是' if stmt.has_where else '否'}")
        print(f"  原始SQL: {stmt.original}")
        if stmt.warning_message:
            print(f"  警告信息: {stmt.warning_message}")
    print()
    
    # 输出危险语句汇总
    if result.dangerous_statements:
        print("=" * 80)
        print("危险语句汇总（将被阻止执行）")
        print("=" * 80)
        for i, stmt in enumerate(result.dangerous_statements, 1):
            print(f"\n危险语句 {i}:")
            print(f"  操作类型: {stmt.action.value}")
            print(f"  操作对象: {', '.join(stmt.objects) if stmt.objects else '无'}")
            print(f"  警告信息: {stmt.warning_message}")
            print(f"  原始SQL: {stmt.original}")
        print()
    
    return result


if __name__ == "__main__":
    # 运行综合测试
    result = run_comprehensive_test()
    
    # 运行单元测试
    print("\n" + "=" * 80)
    print("运行单元测试...")
    print("=" * 80)
    unittest.main(verbosity=2, exit=False)
    
    print("\n" + "=" * 80)
    print("测试完成！")
    print("=" * 80)
