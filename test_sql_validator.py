#!/usr/bin/env python3
"""
SQL安全校验工具测试脚本
测试各种SQL语句的安全校验功能 - 增强版

测试覆盖：
1. GRANT语句解析修复
2. 恒真条件检测（WHERE 1=1等）
3. SQL注释过滤
4. 行号追踪
5. 安全策略配置化
6. 精准拦截模式
"""

import unittest
from sql_security_validator import (
    SQLSecurityValidator,
    validate_sql,
    create_validator,
    SQLStatement,
    ValidationResult,
    ActionType,
    SecurityLevel,
    InterceptionMode,
    SecurityPolicy,
    SQLPreprocessor,
    TautologyDetector,
)


class TestSQLPreprocessor(unittest.TestCase):
    """测试SQL预处理器"""
    
    def test_remove_line_comments(self):
        """测试移除行注释"""
        sql = """
        SELECT * FROM users; -- 这是一条注释
        -- 另一条注释
        INSERT INTO test VALUES (1);
        """
        clean = SQLPreprocessor.remove_sql_comments(sql)
        self.assertNotIn("--", clean)
        self.assertIn("SELECT * FROM users", clean)
        self.assertIn("INSERT INTO test VALUES (1)", clean)
    
    def test_remove_block_comments(self):
        """测试移除块注释"""
        sql = """
        SELECT * FROM users;
        /* 这是一块
           多行注释 */
        INSERT INTO test VALUES (1);
        /* 单行块注释 */
        UPDATE test SET x = 1;
        """
        clean = SQLPreprocessor.remove_sql_comments(sql)
        self.assertNotIn("/*", clean)
        self.assertNotIn("*/", clean)
        self.assertIn("SELECT * FROM users", clean)
        self.assertIn("INSERT INTO test VALUES (1)", clean)
        self.assertIn("UPDATE test SET x = 1", clean)
    
    def test_normalize_sql(self):
        """测试SQL规范化"""
        sql = """
        SELECT   *   FROM 
        users   WHERE   id = 1;
        """
        normalized = SQLPreprocessor.normalize_sql(sql)
        self.assertIn("SELECT * FROM users WHERE id = 1", normalized)
        self.assertNotIn("  ", normalized)
    
    def test_track_line_numbers(self):
        """测试行号追踪"""
        sql = """SELECT 1;
SELECT 2;
-- 注释
SELECT 3;"""
        lines_info = SQLPreprocessor.track_line_numbers(sql)
        
        self.assertEqual(len(lines_info), 3)
        self.assertEqual(lines_info[0]['start_line'], 1)
        self.assertEqual(lines_info[1]['start_line'], 2)
        self.assertEqual(lines_info[2]['start_line'], 4)


class TestTautologyDetector(unittest.TestCase):
    """测试恒真条件检测器"""
    
    def setUp(self):
        self.detector = TautologyDetector()
    
    def test_detect_1_equals_1(self):
        """测试检测 WHERE 1=1"""
        where = "WHERE 1=1"
        result = self.detector.detect(where)
        self.assertTrue(result["has_tautology"])
    
    def test_detect_1_equals_1_with_spaces(self):
        """测试检测 WHERE 1 = 1（带空格）"""
        where = "WHERE 1   =   1"
        result = self.detector.detect(where)
        self.assertTrue(result["has_tautology"])
    
    def test_detect_true_equals_true(self):
        """测试检测 WHERE TRUE=TRUE"""
        where = "WHERE TRUE=TRUE"
        result = self.detector.detect(where)
        self.assertTrue(result["has_tautology"])
    
    def test_detect_null_is_null(self):
        """测试检测 WHERE NULL IS NULL"""
        where = "WHERE NULL IS NULL"
        result = self.detector.detect(where)
        self.assertTrue(result["has_tautology"])
    
    def test_is_effectively_tautology_pure(self):
        """测试纯恒真条件"""
        self.assertTrue(self.detector.is_effectively_tautology("WHERE 1=1"))
        self.assertTrue(self.detector.is_effectively_tautology("WHERE (1=1)"))
    
    def test_is_effectively_tautology_or(self):
        """测试包含OR的恒真条件"""
        self.assertTrue(
            self.detector.is_effectively_tautology("WHERE name = 'test' OR 1=1")
        )
    
    def test_is_effectively_tautology_and(self):
        """测试包含AND的恒真条件（应该返回False，因为有有效条件）"""
        self.assertFalse(
            self.detector.is_effectively_tautology("WHERE id = 1 AND 1=1")
        )
    
    def test_no_tautology(self):
        """测试非恒真条件"""
        where = "WHERE id = 1 AND name = 'test'"
        result = self.detector.detect(where)
        self.assertFalse(result["has_tautology"])


class TestSecurityPolicy(unittest.TestCase):
    """测试安全策略配置"""
    
    def test_default_policy(self):
        """测试默认策略"""
        policy = SecurityPolicy()
        
        self.assertEqual(policy.policy_name, "default")
        self.assertIn(ActionType.DROP, policy.forbidden_actions)
        self.assertIn(ActionType.TRUNCATE, policy.forbidden_actions)
        self.assertIn(ActionType.UPDATE, policy.needs_where_clause)
        self.assertIn(ActionType.DELETE, policy.needs_where_clause)
        self.assertTrue(policy.check_tautology)
        self.assertEqual(policy.interception_mode, InterceptionMode.BLOCK_ALL)
    
    def test_strict_policy(self):
        """测试严格策略"""
        policy = SecurityPolicy.strict_policy()
        
        self.assertEqual(policy.policy_name, "strict")
        self.assertIn(ActionType.DROP, policy.forbidden_actions)
        self.assertIn(ActionType.TRUNCATE, policy.forbidden_actions)
        self.assertIn(ActionType.ALTER, policy.forbidden_actions)
    
    def test_readonly_policy(self):
        """测试只读策略"""
        policy = SecurityPolicy.readonly_policy()
        
        self.assertEqual(policy.policy_name, "readonly")
        self.assertIn(ActionType.INSERT, policy.forbidden_actions)
        self.assertIn(ActionType.UPDATE, policy.forbidden_actions)
        self.assertIn(ActionType.DELETE, policy.forbidden_actions)
        self.assertNotIn(ActionType.UPDATE, policy.needs_where_clause)
    
    def test_audit_policy(self):
        """测试审计策略"""
        policy = SecurityPolicy.audit_policy()
        
        self.assertEqual(policy.policy_name, "audit")
        self.assertEqual(policy.interception_mode, InterceptionMode.REPORT_ONLY)
    
    def test_policy_to_dict_and_from_dict(self):
        """测试策略序列化和反序列化"""
        policy = SecurityPolicy()
        policy.policy_name = "custom"
        policy.forbidden_actions = [ActionType.DROP]
        policy.interception_mode = InterceptionMode.BLOCK_DANGEROUS_ONLY
        
        policy_dict = policy.to_dict()
        self.assertEqual(policy_dict["policy_name"], "custom")
        self.assertEqual(policy_dict["interception_mode"], "block_dangerous_only")
        
        restored_policy = SecurityPolicy.from_dict(policy_dict)
        self.assertEqual(restored_policy.policy_name, "custom")
        self.assertEqual(restored_policy.interception_mode, InterceptionMode.BLOCK_DANGEROUS_ONLY)
    
    def test_custom_rules(self):
        """测试自定义规则"""
        policy = SecurityPolicy()
        policy.custom_rules = [
            {
                "name": "no_sensitive_table",
                "pattern": r"FROM\s+sensitive",
                "message": "禁止访问敏感表",
                "severity": "dangerous",
            }
        ]
        
        self.assertEqual(len(policy.custom_rules), 1)
        self.assertEqual(policy.custom_rules[0]["name"], "no_sensitive_table")


class TestSQLSecurityValidator(unittest.TestCase):
    """测试SQL安全校验器"""
    
    def setUp(self):
        self.validator = SQLSecurityValidator()
    
    def test_grant_statement_detection(self):
        """测试GRANT语句检测"""
        sql = "GRANT ALL ON users TO 'user'@'localhost';"
        result = self.validator.validate(sql)
        
        self.assertEqual(len(result.statements), 1)
        self.assertEqual(result.statements[0].action, ActionType.GRANT)
    
    def test_grant_all_blocked(self):
        """测试GRANT ALL被阻止"""
        sql = "GRANT ALL ON users TO 'user'@'localhost';"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertIn("禁止的GRANT权限", result.dangerous_statements[0].warning_message)
    
    def test_grant_select_allowed(self):
        """测试GRANT SELECT被允许"""
        sql = "GRANT SELECT ON users TO 'user'@'localhost';"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 0)
    
    def test_delete_without_where_blocked(self):
        """测试不带WHERE的DELETE被阻止"""
        sql = "DELETE FROM users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertIn("缺少WHERE限定条件", result.dangerous_statements[0].warning_message)
    
    def test_delete_with_where_allowed(self):
        """测试带WHERE的DELETE被允许"""
        sql = "DELETE FROM users WHERE id = 1;"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 0)
    
    def test_delete_with_tautology_where_blocked(self):
        """测试带恒真条件WHERE的DELETE被阻止"""
        sql = "DELETE FROM users WHERE 1=1;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertTrue(result.dangerous_statements[0].has_tautology)
    
    def test_delete_with_or_tautology_blocked(self):
        """测试带OR恒真条件的DELETE被阻止"""
        sql = "DELETE FROM users WHERE name = 'test' OR 1=1;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
    
    def test_update_without_where_blocked(self):
        """测试不带WHERE的UPDATE被阻止"""
        sql = "UPDATE users SET status = 'active';"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
    
    def test_drop_table_blocked(self):
        """测试DROP TABLE被阻止"""
        sql = "DROP TABLE users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertIn("禁止的操作类型", result.dangerous_statements[0].warning_message)
    
    def test_truncate_table_blocked(self):
        """测试TRUNCATE TABLE被阻止"""
        sql = "TRUNCATE TABLE users;"
        result = self.validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
    
    def test_select_always_allowed(self):
        """测试SELECT总是被允许"""
        sqls = [
            "SELECT * FROM users;",
            "SELECT * FROM users WHERE 1=1;",
            "SELECT * FROM users WHERE id = 1 OR 1=1;",
        ]
        for sql in sqls:
            result = self.validator.validate(sql)
            self.assertTrue(result.allowed, f"应该允许: {sql}")
    
    def test_insert_allowed(self):
        """测试INSERT被允许"""
        sql = "INSERT INTO users (name) VALUES ('test');"
        result = self.validator.validate(sql)
        
        self.assertTrue(result.allowed)
    
    def test_line_number_tracking(self):
        """测试行号追踪"""
        sql = """SELECT 1;
SELECT 2;
SELECT 3;"""
        result = self.validator.validate(sql)
        
        self.assertEqual(len(result.statements), 3)
        self.assertEqual(result.statements[0].line_number, 1)
        self.assertEqual(result.statements[1].line_number, 2)
        self.assertEqual(result.statements[2].line_number, 3)
    
    def test_forbidden_objects(self):
        """测试禁止的对象"""
        policy = SecurityPolicy()
        policy.forbidden_objects = ["secret_table"]
        validator = SQLSecurityValidator(policy=policy)
        
        sql = "SELECT * FROM secret_table;"
        result = validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertIn("禁止操作的对象", result.dangerous_statements[0].warning_message)
    
    def test_forbidden_object_patterns(self):
        """测试禁止的对象模式"""
        policy = SecurityPolicy()
        policy.forbidden_object_patterns = [r"^temp_"]
        validator = SQLSecurityValidator(policy=policy)
        
        sql = "SELECT * FROM temp_users;"
        result = validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertIn("匹配模式", result.dangerous_statements[0].warning_message)


class TestInterceptionModes(unittest.TestCase):
    """测试不同的拦截模式"""
    
    def test_block_all_mode_with_dangerous(self):
        """测试BLOCK_ALL模式 - 有危险语句时全部阻止"""
        policy = SecurityPolicy()
        policy.interception_mode = InterceptionMode.BLOCK_ALL
        validator = SQLSecurityValidator(policy=policy)
        
        sql = """
        SELECT * FROM users;
        DELETE FROM users;
        SELECT * FROM orders;
        """
        result = validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.statements), 3)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertEqual(len(result.blocked_statements), 1)
        self.assertEqual(len(result.allowed_statements), 0)
    
    def test_block_all_mode_safe(self):
        """测试BLOCK_ALL模式 - 全安全时允许"""
        policy = SecurityPolicy()
        policy.interception_mode = InterceptionMode.BLOCK_ALL
        validator = SQLSecurityValidator(policy=policy)
        
        sql = """
        SELECT * FROM users WHERE id = 1;
        INSERT INTO orders (user_id) VALUES (1);
        """
        result = validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.allowed_statements), 2)
        self.assertEqual(len(result.blocked_statements), 0)
    
    def test_block_dangerous_only_mode(self):
        """测试BLOCK_DANGEROUS_ONLY模式 - 只阻止危险语句"""
        policy = SecurityPolicy()
        policy.interception_mode = InterceptionMode.BLOCK_DANGEROUS_ONLY
        validator = SQLSecurityValidator(policy=policy)
        
        sql = """
        SELECT * FROM users WHERE id = 1;
        DELETE FROM users;
        INSERT INTO orders (user_id) VALUES (1);
        DROP TABLE audit_logs;
        SELECT * FROM products;
        """
        result = validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 5)
        self.assertEqual(len(result.dangerous_statements), 2)
        self.assertEqual(len(result.blocked_statements), 2)
        self.assertEqual(len(result.allowed_statements), 3)
        
        allowed_actions = [stmt.action for stmt in result.allowed_statements]
        self.assertIn(ActionType.SELECT, allowed_actions)
        self.assertIn(ActionType.INSERT, allowed_actions)
        
        blocked_actions = [stmt.action for stmt in result.blocked_statements]
        self.assertIn(ActionType.DELETE, blocked_actions)
        self.assertIn(ActionType.DROP, blocked_actions)
    
    def test_report_only_mode(self):
        """测试REPORT_ONLY模式 - 只报告不拦截"""
        policy = SecurityPolicy()
        policy.interception_mode = InterceptionMode.REPORT_ONLY
        validator = SQLSecurityValidator(policy=policy)
        
        sql = """
        DELETE FROM users;
        DROP TABLE orders;
        SELECT * FROM products;
        """
        result = validator.validate(sql)
        
        self.assertTrue(result.allowed)
        self.assertEqual(len(result.statements), 3)
        self.assertEqual(len(result.dangerous_statements), 2)
        self.assertEqual(len(result.blocked_statements), 0)
        self.assertEqual(len(result.allowed_statements), 3)


class TestCustomRules(unittest.TestCase):
    """测试自定义规则"""
    
    def test_custom_rule_blocking(self):
        """测试自定义规则阻止"""
        policy = SecurityPolicy()
        policy.custom_rules = [
            {
                "name": "no_delete_users",
                "pattern": r"DELETE\s+FROM\s+users",
                "message": "禁止删除users表",
                "severity": "dangerous",
            }
        ]
        validator = SQLSecurityValidator(policy=policy)
        
        sql = "DELETE FROM users WHERE id = 1;"
        result = validator.validate(sql)
        
        self.assertFalse(result.allowed)
        self.assertEqual(len(result.dangerous_statements), 1)
        self.assertIn("禁止删除users表", result.dangerous_statements[0].warning_message)


class TestComprehensiveScenario(unittest.TestCase):
    """综合场景测试"""
    
    def test_real_world_scenario(self):
        """测试真实世界场景"""
        sql = """
        -- 这是用户管理脚本
        /* 多行注释
           用于说明脚本用途 */
        SELECT * FROM users WHERE status = 'active';  -- 查询活跃用户
        
        -- 危险操作：删除所有用户
        DELETE FROM users;
        
        -- 更新订单状态
        UPDATE orders SET status = 'processed' WHERE created_at < '2024-01-01';
        
        -- 危险操作：用恒真条件绕过限制
        UPDATE products SET price = 0 WHERE 1=1;
        
        -- 危险操作：删除表
        DROP TABLE audit_logs;
        
        -- 危险操作：授权全部权限
        GRANT ALL ON database.* TO 'admin'@'localhost';
        
        -- 安全操作：插入新用户
        INSERT INTO users (name, email) VALUES ('New User', 'new@example.com');
        
        -- 安全操作：带条件删除
        DELETE FROM temp_data WHERE created_at < '2024-01-01';
        """
        
        print("\n" + "=" * 70)
        print("综合场景测试 - 使用精准拦截模式")
        print("=" * 70)
        
        policy = SecurityPolicy()
        policy.interception_mode = InterceptionMode.BLOCK_DANGEROUS_ONLY
        validator = SQLSecurityValidator(policy=policy)
        
        result = validator.validate(sql)
        
        print(f"\n拦截模式: {result.mode.value}")
        print(f"是否允许执行: {'是' if result.allowed else '否'}")
        print(f"总语句数: {len(result.statements)}")
        print(f"危险语句数: {len(result.dangerous_statements)}")
        print(f"阻止语句数: {len(result.blocked_statements)}")
        print(f"允许语句数: {len(result.allowed_statements)}")
        print(f"摘要: {result.summary}")
        
        if result.dangerous_statements:
            print("\n危险语句详情:")
            for i, stmt in enumerate(result.dangerous_statements, 1):
                print(f"\n  {i}. 行号 {stmt.line_number}:")
                print(f"     操作类型: {stmt.action.value}")
                print(f"     操作对象: {', '.join(stmt.objects) if stmt.objects else '无'}")
                print(f"     恒真条件: {'是' if stmt.has_tautology else '否'}")
                print(f"     违规: {stmt.warning_message}")
                print(f"     SQL: {stmt.original[:60]}...")
        
        self.assertEqual(len(result.statements), 8)
        self.assertEqual(len(result.dangerous_statements), 4)
        self.assertEqual(len(result.blocked_statements), 4)
        self.assertEqual(len(result.allowed_statements), 4)
        
        blocked_actions = [stmt.action for stmt in result.blocked_statements]
        self.assertEqual(blocked_actions.count(ActionType.DELETE), 1)
        self.assertEqual(blocked_actions.count(ActionType.UPDATE), 1)
        self.assertEqual(blocked_actions.count(ActionType.DROP), 1)
        self.assertEqual(blocked_actions.count(ActionType.GRANT), 1)


def run_demonstration():
    """运行演示"""
    print("\n" + "=" * 80)
    print("SQL安全校验工具 - 增强版演示")
    print("=" * 80)
    
    test_sql = """
    -- 这是一行注释
    SELECT * FROM users WHERE id = 1;
    
    /* 这是块注释 */
    DELETE FROM users;
    
    UPDATE orders SET status = 'processed' WHERE 1=1;
    
    DROP TABLE audit_logs;
    
    GRANT ALL ON database.* TO 'admin'@'localhost';
    
    INSERT INTO products (name) VALUES ('Test');
    
    DELETE FROM temp_data WHERE created_at < '2024-01-01';
    """
    
    print("\n" + "-" * 80)
    print("测试1: 默认策略 (BLOCK_ALL)")
    print("-" * 80)
    
    result1 = validate_sql(test_sql)
    print(f"拦截模式: {result1.mode.value}")
    print(f"是否允许执行: {'是' if result1.allowed else '否'}")
    print(f"危险语句数: {len(result1.dangerous_statements)}")
    print(f"摘要: {result1.summary}")
    
    print("\n" + "-" * 80)
    print("测试2: 精准拦截模式 (BLOCK_DANGEROUS_ONLY)")
    print("-" * 80)
    
    policy2 = SecurityPolicy()
    policy2.interception_mode = InterceptionMode.BLOCK_DANGEROUS_ONLY
    result2 = validate_sql(test_sql, policy=policy2)
    
    print(f"拦截模式: {result2.mode.value}")
    print(f"是否允许执行: {'是' if result2.allowed else '否'}")
    print(f"总语句数: {len(result2.statements)}")
    print(f"阻止语句数: {len(result2.blocked_statements)}")
    print(f"允许语句数: {len(result2.allowed_statements)}")
    print(f"摘要: {result2.summary}")
    
    if result2.allowed_statements:
        print("\n允许执行的语句:")
        for i, stmt in enumerate(result2.allowed_statements, 1):
            print(f"  {i}. [行{stmt.line_number}][{stmt.action.value}] {stmt.original[:50]}...")
    
    print("\n" + "-" * 80)
    print("测试3: 审计模式 (REPORT_ONLY)")
    print("-" * 80)
    
    policy3 = SecurityPolicy.audit_policy()
    result3 = validate_sql(test_sql, policy=policy3)
    
    print(f"拦截模式: {result3.mode.value}")
    print(f"是否允许执行: {'是' if result3.allowed else '否'}")
    print(f"阻止语句数: {len(result3.blocked_statements)}")
    print(f"允许语句数: {len(result3.allowed_statements)}")
    
    print("\n" + "-" * 80)
    print("测试4: 只读策略 (READONLY)")
    print("-" * 80)
    
    policy4 = SecurityPolicy.readonly_policy()
    result4 = validate_sql(test_sql, policy=policy4)
    
    print(f"策略名称: {result4.policy_summary['policy_name']}")
    print(f"是否允许执行: {'是' if result4.allowed else '否'}")
    print(f"危险语句数: {len(result4.dangerous_statements)}")
    
    print("\n" + "=" * 80)
    print("演示完成")
    print("=" * 80)


if __name__ == "__main__":
    run_demonstration()
    
    print("\n" + "=" * 80)
    print("运行单元测试...")
    print("=" * 80)
    
    unittest.main(verbosity=2, exit=False)
    
    print("\n" + "=" * 80)
    print("测试完成！")
    print("=" * 80)
