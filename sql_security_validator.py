#!/usr/bin/env python3
"""
SQL语句安全校验工具 - 指令鉴权工具
用于在执行DB操作前校验SQL语句的安全性
"""

from typing import List, Dict, Any, Optional
from sqlglot import parse, exp, errors
from dataclasses import dataclass
from enum import Enum


class SecurityLevel(Enum):
    """安全级别"""
    SAFE = "safe"
    WARNING = "warning"
    DANGEROUS = "dangerous"


class ActionType(Enum):
    """操作类型"""
    SELECT = "select"
    INSERT = "insert"
    UPDATE = "update"
    DELETE = "delete"
    DROP = "drop"
    CREATE = "create"
    ALTER = "alter"
    TRUNCATE = "truncate"
    GRANT = "grant"
    REVOKE = "revoke"
    OTHER = "other"


@dataclass
class SQLStatement:
    """SQL语句信息"""
    original: str
    action: ActionType
    objects: List[str]
    has_where: bool = False
    is_dangerous: bool = False
    warning_message: Optional[str] = None


@dataclass
class ValidationResult:
    """校验结果"""
    allowed: bool
    statements: List[SQLStatement]
    dangerous_statements: List[SQLStatement]
    summary: str


class SQLSecurityValidator:
    """SQL语句安全校验器"""
    
    # 危险操作类型
    DANGEROUS_ACTIONS = {ActionType.DROP, ActionType.TRUNCATE}
    
    # 需要检查WHERE子句的操作类型
    NEEDS_WHERE_CLAUSE = {ActionType.UPDATE, ActionType.DELETE}
    
    def __init__(self):
        """初始化校验器"""
        pass
    
    def parse_sql(self, sql_text: str) -> List[SQLStatement]:
        """
        解析SQL文本，提取所有操作动作和对象
        
        Args:
            sql_text: 原始SQL文本
            
        Returns:
            解析后的SQL语句列表
        """
        statements = []
        
        try:
            # 解析SQL语句
            parsed = parse(sql_text, read="mysql")
            
            for statement in parsed:
                if statement is None:
                    continue
                    
                # 确定操作类型
                action = self._determine_action_type(statement)
                
                # 提取操作对象
                objects = self._extract_objects(statement)
                
                # 检查是否有WHERE子句
                has_where = self._has_where_clause(statement)
                
                # 创建SQL语句对象
                sql_stmt = SQLStatement(
                    original=statement.sql(dialect="mysql"),
                    action=action,
                    objects=objects,
                    has_where=has_where
                )
                
                statements.append(sql_stmt)
                
        except errors.ParseError as e:
            # 解析错误处理
            sql_stmt = SQLStatement(
                original=sql_text,
                action=ActionType.OTHER,
                objects=[],
                is_dangerous=True,
                warning_message=f"SQL解析错误: {str(e)}"
            )
            statements.append(sql_stmt)
            
        return statements
    
    def _determine_action_type(self, statement: exp.Expression) -> ActionType:
        """
        确定SQL语句的操作类型
        
        Args:
            statement: 解析后的SQL语句对象
            
        Returns:
            操作类型
        """
        if isinstance(statement, exp.Select):
            return ActionType.SELECT
        elif isinstance(statement, exp.Insert):
            return ActionType.INSERT
        elif isinstance(statement, exp.Update):
            return ActionType.UPDATE
        elif isinstance(statement, exp.Delete):
            return ActionType.DELETE
        elif isinstance(statement, exp.Drop):
            return ActionType.DROP
        elif isinstance(statement, exp.Create):
            return ActionType.CREATE
        elif isinstance(statement, exp.Alter):
            return ActionType.ALTER
        elif isinstance(statement, exp.TruncateTable):
            return ActionType.TRUNCATE
        elif isinstance(statement, exp.Grant):
            return ActionType.GRANT
        else:
            return ActionType.OTHER
    
    def _extract_objects(self, statement: exp.Expression) -> List[str]:
        """
        提取SQL语句中的操作对象（表名等）
        
        Args:
            statement: 解析后的SQL语句对象
            
        Returns:
            操作对象列表
        """
        objects = []
        
        # 提取表名
        tables = statement.find_all(exp.Table)
        for table in tables:
            table_name = table.name
            if table_name not in objects:
                objects.append(table_name)
        
        # 尝试从Command类型中提取对象（用于GRANT等语句）
        if isinstance(statement, exp.Command):
            # 从原始SQL中尝试提取表名
            original_sql = statement.sql(dialect="mysql").upper()
            # 简单的模式匹配来提取对象
            import re
            # 匹配 ON 后面的表名
            match = re.search(r'ON\s+([\w.*]+)', original_sql)
            if match:
                obj = match.group(1)
                if obj not in objects:
                    objects.append(obj)
        
        return objects
    
    def _has_where_clause(self, statement: exp.Expression) -> bool:
        """
        检查SQL语句是否有WHERE子句
        
        Args:
            statement: 解析后的SQL语句对象
            
        Returns:
            是否有WHERE子句
        """
        # 查找WHERE子句
        where = statement.find(exp.Where)
        return where is not None
    
    def validate_statement(self, statement: SQLStatement) -> SQLStatement:
        """
        校验单个SQL语句的安全性
        
        Args:
            statement: SQL语句信息
            
        Returns:
            校验后的SQL语句信息（包含危险标记和警告信息）
        """
        # 检查是否是危险操作
        if statement.action in self.DANGEROUS_ACTIONS:
            statement.is_dangerous = True
            statement.warning_message = f"危险操作: {statement.action.value} 不被允许"
            return statement
        
        # 检查GRANT ALL（即使被解析为OTHER类型也要检查）
        original_sql = statement.original.upper()
        if "GRANT ALL" in original_sql or "GRANT ALL PRIVILEGES" in original_sql:
            statement.is_dangerous = True
            statement.warning_message = "危险操作: GRANT ALL 不被允许"
            return statement
        
        # 检查UPDATE和DELETE是否有WHERE子句
        if statement.action in self.NEEDS_WHERE_CLAUSE and not statement.has_where:
            statement.is_dangerous = True
            statement.warning_message = f"危险操作: {statement.action.value} 语句缺少WHERE限定条件"
            return statement
        
        return statement
    
    def validate(self, sql_text: str) -> ValidationResult:
        """
        校验SQL文本的安全性
        
        Args:
            sql_text: 原始SQL文本
            
        Returns:
            校验结果
        """
        # 解析SQL
        statements = self.parse_sql(sql_text)
        
        # 校验每个语句
        dangerous_statements = []
        for stmt in statements:
            validated_stmt = self.validate_statement(stmt)
            if validated_stmt.is_dangerous:
                dangerous_statements.append(validated_stmt)
        
        # 确定是否允许执行
        allowed = len(dangerous_statements) == 0
        
        # 生成摘要
        if allowed:
            summary = f"所有 {len(statements)} 条SQL语句均通过安全校验"
        else:
            summary = f"发现 {len(dangerous_statements)} 条危险语句，执行被阻止"
        
        return ValidationResult(
            allowed=allowed,
            statements=statements,
            dangerous_statements=dangerous_statements,
            summary=summary
        )


def validate_sql(sql_text: str) -> ValidationResult:
    """
    便捷函数：校验SQL文本的安全性
    
    Args:
        sql_text: 原始SQL文本
        
    Returns:
        校验结果
    """
    validator = SQLSecurityValidator()
    return validator.validate(sql_text)


if __name__ == "__main__":
    # 示例用法
    test_sql = """
    SELECT * FROM users;
    DELETE FROM users;
    """
    
    result = validate_sql(test_sql)
    
    print("=" * 60)
    print("SQL安全校验结果")
    print("=" * 60)
    print(f"是否允许执行: {'是' if result.allowed else '否'}")
    print(f"总语句数: {len(result.statements)}")
    print(f"危险语句数: {len(result.dangerous_statements)}")
    print(f"摘要: {result.summary}")
    print()
    
    if result.dangerous_statements:
        print("危险语句详情:")
        for i, stmt in enumerate(result.dangerous_statements, 1):
            print(f"  {i}. 操作类型: {stmt.action.value}")
            print(f"     操作对象: {', '.join(stmt.objects) if stmt.objects else '无'}")
            print(f"     警告信息: {stmt.warning_message}")
            print(f"     原始SQL: {stmt.original}")
            print()
