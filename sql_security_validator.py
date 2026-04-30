#!/usr/bin/env python3
"""
SQL语句安全校验工具 - 指令鉴权工具
用于在执行DB操作前校验SQL语句的安全性

改进功能：
1. 修复GRANT语句解析
2. 增加恒真条件检测（WHERE 1=1, WHERE TRUE等）
3. 过滤SQL注释
4. 增强解析稳定性
5. 为每条语句添加行号
6. 支持安全策略配置化
7. 实现危险语句精准拦截而非全量阻止
"""

import re
from typing import List, Dict, Any, Optional, Union, Callable
from sqlglot import parse, exp, errors
from dataclasses import dataclass, field
from enum import Enum
from copy import deepcopy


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
    COMMENT = "comment"
    OTHER = "other"


class InterceptionMode(Enum):
    """拦截模式"""
    BLOCK_ALL = "block_all"
    BLOCK_DANGEROUS_ONLY = "block_dangerous_only"
    REPORT_ONLY = "report_only"


@dataclass
class SQLStatement:
    """SQL语句信息"""
    original: str
    clean_sql: str
    action: ActionType
    objects: List[str]
    has_where: bool = False
    where_condition: Optional[str] = None
    has_tautology: bool = False
    tautology_details: Optional[str] = None
    line_number: int = 1
    is_dangerous: bool = False
    risk_level: SecurityLevel = SecurityLevel.SAFE
    warning_message: Optional[str] = None
    policy_violations: List[str] = field(default_factory=list)


@dataclass
class ValidationResult:
    """校验结果"""
    allowed: bool
    mode: InterceptionMode
    statements: List[SQLStatement]
    dangerous_statements: List[SQLStatement]
    safe_statements: List[SQLStatement]
    blocked_statements: List[SQLStatement]
    allowed_statements: List[SQLStatement]
    summary: str
    policy_summary: Dict[str, Any]


@dataclass
class SecurityPolicy:
    """
    安全策略配置
    
    支持配置化的安全策略，包括：
    1. 禁止的操作类型
    2. 禁止的对象（表名、库名等）
    3. 需要WHERE子句的操作
    4. 禁止的GRANT权限
    5. 恒真条件检测规则
    6. 自定义校验规则
    """
    
    policy_name: str = "default"
    policy_version: str = "1.0"
    
    forbidden_actions: List[ActionType] = field(default_factory=lambda: [
        ActionType.DROP,
        ActionType.TRUNCATE,
    ])
    
    forbidden_objects: List[str] = field(default_factory=list)
    forbidden_object_patterns: List[str] = field(default_factory=list)
    
    needs_where_clause: List[ActionType] = field(default_factory=lambda: [
        ActionType.UPDATE,
        ActionType.DELETE,
    ])
    
    forbidden_grant_privileges: List[str] = field(default_factory=lambda: [
        "ALL",
        "ALL PRIVILEGES",
        "SUPER",
        "FILE",
        "PROCESS",
        "RELOAD",
        "SHUTDOWN",
        "CREATE TABLESPACE",
        "CREATE USER",
        "REPLICATION CLIENT",
        "REPLICATION SLAVE",
    ])
    
    check_tautology: bool = True
    tautology_patterns: List[str] = field(default_factory=lambda: [
        r"1\s*=\s*1",
        r"TRUE\s*=\s*TRUE",
        r"'[^']*'\s*=\s*'[^']*'",
        r"NULL\s+IS\s+NULL",
        r"EXISTS\s*\(\s*SELECT\s+1\s*\)",
        r"1\s+IN\s*\(\s*1\s*\)",
    ])
    
    max_rows_allowed: Optional[int] = None
    limit_required: bool = False
    
    custom_rules: List[Dict[str, Any]] = field(default_factory=list)
    
    interception_mode: InterceptionMode = InterceptionMode.BLOCK_ALL
    allow_warnings: bool = False
    
    description: str = "默认安全策略"
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "policy_name": self.policy_name,
            "policy_version": self.policy_version,
            "forbidden_actions": [a.value for a in self.forbidden_actions],
            "forbidden_objects": self.forbidden_objects,
            "forbidden_object_patterns": self.forbidden_object_patterns,
            "needs_where_clause": [a.value for a in self.needs_where_clause],
            "forbidden_grant_privileges": self.forbidden_grant_privileges,
            "check_tautology": self.check_tautology,
            "tautology_patterns": self.tautology_patterns,
            "max_rows_allowed": self.max_rows_allowed,
            "limit_required": self.limit_required,
            "interception_mode": self.interception_mode.value,
            "allow_warnings": self.allow_warnings,
            "description": self.description,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityPolicy":
        """从字典加载策略"""
        policy = cls()
        policy.policy_name = data.get("policy_name", "default")
        policy.policy_version = data.get("policy_version", "1.0")
        
        if "forbidden_actions" in data:
            policy.forbidden_actions = [
                ActionType(a) for a in data["forbidden_actions"]
            ]
        
        policy.forbidden_objects = data.get("forbidden_objects", [])
        policy.forbidden_object_patterns = data.get("forbidden_object_patterns", [])
        
        if "needs_where_clause" in data:
            policy.needs_where_clause = [
                ActionType(a) for a in data["needs_where_clause"]
            ]
        
        policy.forbidden_grant_privileges = data.get(
            "forbidden_grant_privileges", policy.forbidden_grant_privileges
        )
        policy.check_tautology = data.get("check_tautology", True)
        policy.tautology_patterns = data.get(
            "tautology_patterns", policy.tautology_patterns
        )
        policy.max_rows_allowed = data.get("max_rows_allowed")
        policy.limit_required = data.get("limit_required", False)
        policy.custom_rules = data.get("custom_rules", [])
        
        if "interception_mode" in data:
            policy.interception_mode = InterceptionMode(data["interception_mode"])
        
        policy.allow_warnings = data.get("allow_warnings", False)
        policy.description = data.get("description", "自定义安全策略")
        
        return policy
    
    @classmethod
    def strict_policy(cls) -> "SecurityPolicy":
        """创建严格的安全策略"""
        policy = cls(
            policy_name="strict",
            description="严格安全策略 - 禁止所有危险操作",
            interception_mode=InterceptionMode.BLOCK_ALL,
        )
        policy.forbidden_actions = [
            ActionType.DROP,
            ActionType.TRUNCATE,
            ActionType.ALTER,
        ]
        policy.forbidden_grant_privileges = [
            "ALL",
            "ALL PRIVILEGES",
            "SUPER",
            "FILE",
            "PROCESS",
            "RELOAD",
            "SHUTDOWN",
            "CREATE TABLESPACE",
            "CREATE USER",
            "REPLICATION CLIENT",
            "REPLICATION SLAVE",
            "ALTER",
            "DROP",
        ]
        return policy
    
    @classmethod
    def readonly_policy(cls) -> "SecurityPolicy":
        """创建只读安全策略"""
        policy = cls(
            policy_name="readonly",
            description="只读安全策略 - 只允许SELECT操作",
            interception_mode=InterceptionMode.BLOCK_ALL,
        )
        policy.forbidden_actions = [
            ActionType.INSERT,
            ActionType.UPDATE,
            ActionType.DELETE,
            ActionType.DROP,
            ActionType.TRUNCATE,
            ActionType.CREATE,
            ActionType.ALTER,
            ActionType.GRANT,
            ActionType.REVOKE,
        ]
        policy.needs_where_clause = []
        return policy
    
    @classmethod
    def audit_policy(cls) -> "SecurityPolicy":
        """创建审计模式策略 - 只报告不拦截"""
        policy = cls(
            policy_name="audit",
            description="审计模式 - 只报告不拦截",
            interception_mode=InterceptionMode.REPORT_ONLY,
        )
        return policy


class SQLPreprocessor:
    """SQL预处理器"""
    
    @staticmethod
    def remove_sql_comments(sql: str, preserve_separator: bool = True) -> str:
        """
        移除SQL注释
        
        重要：用空格代替注释内容，防止关键字粘连
        例如：GRANT/* comment */ALL → GRANT ALL（而不是 GRANTALL）
        
        Args:
            sql: 原始SQL文本
            preserve_separator: 是否用空格代替注释（保持关键字分离）
            
        Returns:
            移除注释后的SQL文本
        """
        replacement = ' ' if preserve_separator else ''
        
        sql = re.sub(r'--.*$', replacement, sql, flags=re.MULTILINE)
        
        sql = re.sub(r'/\*[\s\S]*?\*/', replacement, sql)
        
        sql = re.sub(r' +', ' ', sql)
        sql = re.sub(r'^\s+', '', sql, flags=re.MULTILINE)
        sql = re.sub(r'\s+$', '', sql, flags=re.MULTILINE)
        
        return sql.strip()
    
    @staticmethod
    def remove_sql_comments_aggressive(sql: str) -> str:
        """
        激进的SQL注释移除 - 多层防御
        
        先进行完整的注释移除，同时确保关键字不会粘连
        
        Args:
            sql: 原始SQL文本
            
        Returns:
            彻底移除注释后的SQL文本
        """
        result = sql
        
        result = SQLPreprocessor.remove_sql_comments(result, preserve_separator=True)
        
        result = re.sub(r'/\*[^*]*\*+([^/*][^*]*\*+)*/', ' ', result)
        
        result = re.sub(r' +', ' ', result)
        result = result.strip()
        
        return result
    
    @staticmethod
    def _is_comment_line(line: str) -> bool:
        """
        检查一行是否是纯注释行
        
        Args:
            line: 一行文本
            
        Returns:
            是否是纯注释行
        """
        stripped = line.strip()
        if stripped.startswith('--'):
            return True
        if stripped.startswith('/*') and stripped.endswith('*/'):
            return True
        return False
    
    @staticmethod
    def _has_sql_content(line: str) -> bool:
        """
        检查一行是否包含实际SQL内容（非纯注释）
        
        Args:
            line: 一行文本
            
        Returns:
            是否包含SQL内容
        """
        stripped = line.strip()
        if not stripped:
            return False
        if SQLPreprocessor._is_comment_line(line):
            return False
        return True
    
    @staticmethod
    def track_line_numbers(sql: str) -> List[Dict[str, Any]]:
        """
        追踪每条语句的行号
        
        Args:
            sql: 原始SQL文本
            
        Returns:
            包含行号信息的语句列表
        """
        lines = sql.split('\n')
        statements_with_lines = []
        
        current_statement = []
        start_line = None
        found_first_sql_line = False
        
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            
            if SQLPreprocessor._has_sql_content(line):
                if not found_first_sql_line:
                    start_line = line_num
                    found_first_sql_line = True
                
                current_statement.append(line)
                
                if stripped.endswith(';'):
                    if start_line is not None:
                        statements_with_lines.append({
                            'statement': '\n'.join(current_statement),
                            'start_line': start_line,
                            'end_line': line_num,
                        })
                    current_statement = []
                    start_line = None
                    found_first_sql_line = False
            
            elif stripped and SQLPreprocessor._is_comment_line(line):
                current_statement.append(line)
        
        if current_statement and found_first_sql_line:
            if start_line is not None:
                statements_with_lines.append({
                    'statement': '\n'.join(current_statement),
                    'start_line': start_line,
                    'end_line': len(lines),
                })
        
        return statements_with_lines
    
    @staticmethod
    def normalize_sql(sql: str) -> str:
        """
        规范化SQL文本
        
        Args:
            sql: 原始SQL文本
            
        Returns:
            规范化后的SQL文本
        """
        sql = SQLPreprocessor.remove_sql_comments(sql)
        sql = re.sub(r'\s+', ' ', sql)
        sql = sql.strip()
        return sql


@dataclass
class GrantParseResult:
    """GRANT语句解析结果"""
    is_grant_statement: bool
    privileges: List[str]
    objects: List[str]
    users: List[str]
    has_all_privileges: bool
    has_with_grant_option: bool
    raw_sql: str
    clean_sql: str


class GrantParser:
    """
    独立的GRANT语句解析器
    
    专门用于解析GRANT语句，不依赖外部SQL解析库，
    确保即使在注释穿插、关键字变形等情况下也能正确识别危险权限。
    
    多层防御：
    1. 预处理：彻底移除所有注释
    2. 关键字检测：多种模式匹配GRANT语句
    3. 权限提取：精确识别危险权限
    """
    
    DANGEROUS_PRIVILEGES = [
        "ALL",
        "ALL PRIVILEGES",
        "SUPER",
        "FILE",
        "PROCESS",
        "RELOAD",
        "SHUTDOWN",
        "CREATE TABLESPACE",
        "CREATE USER",
        "REPLICATION CLIENT",
        "REPLICATION SLAVE",
        "ALTER",
        "DROP",
        "CREATE",
        "DELETE",
        "UPDATE",
        "INSERT",
        "SELECT",
    ]
    
    GRANT_PATTERNS = [
        r'^\s*GRANT\s+',
        r'^\s*GRANT\b',
    ]
    
    ALL_PRIVILEGES_PATTERNS = [
        r'\bALL\s+PRIVILEGES\b',
        r'\bALL\b',
    ]
    
    WITH_GRANT_OPTION_PATTERN = r'\bWITH\s+GRANT\s+OPTION\b'
    
    @staticmethod
    def is_grant_statement(sql: str) -> bool:
        """
        检测语句是否是GRANT语句
        
        Args:
            sql: SQL语句文本
            
        Returns:
            是否是GRANT语句
        """
        clean_sql = SQLPreprocessor.remove_sql_comments_aggressive(sql)
        clean_sql_upper = clean_sql.upper()
        
        for pattern in GrantParser.GRANT_PATTERNS:
            if re.search(pattern, clean_sql_upper, re.IGNORECASE):
                return True
        
        return False
    
    @staticmethod
    def parse_grant_statement(sql: str) -> GrantParseResult:
        """
        解析GRANT语句
        
        Args:
            sql: 原始SQL语句
            
        Returns:
            解析结果
        """
        clean_sql = SQLPreprocessor.remove_sql_comments_aggressive(sql)
        clean_sql_upper = clean_sql.upper()
        
        is_grant = GrantParser.is_grant_statement(sql)
        
        if not is_grant:
            return GrantParseResult(
                is_grant_statement=False,
                privileges=[],
                objects=[],
                users=[],
                has_all_privileges=False,
                has_with_grant_option=False,
                raw_sql=sql,
                clean_sql=clean_sql,
            )
        
        has_all_privileges = False
        for pattern in GrantParser.ALL_PRIVILEGES_PATTERNS:
            if re.search(pattern, clean_sql_upper, re.IGNORECASE):
                has_all_privileges = True
                break
        
        has_with_grant_option = bool(
            re.search(
                GrantParser.WITH_GRANT_OPTION_PATTERN,
                clean_sql_upper,
                re.IGNORECASE
            )
        )
        
        privileges = GrantParser._extract_privileges(clean_sql_upper)
        objects = GrantParser._extract_objects(clean_sql_upper)
        users = GrantParser._extract_users(clean_sql_upper)
        
        return GrantParseResult(
            is_grant_statement=True,
            privileges=privileges,
            objects=objects,
            users=users,
            has_all_privileges=has_all_privileges,
            has_with_grant_option=has_with_grant_option,
            raw_sql=sql,
            clean_sql=clean_sql,
        )
    
    @staticmethod
    def _extract_privileges(sql_upper: str) -> List[str]:
        """
        从GRANT语句中提取权限列表
        
        Args:
            sql_upper: 大写的SQL文本
            
        Returns:
            权限列表
        """
        privileges = []
        
        grant_match = re.match(
            r'^\s*GRANT\s+(.+?)\s+ON\s+',
            sql_upper,
            re.IGNORECASE | re.DOTALL
        )
        
        if grant_match:
            priv_part = grant_match.group(1).strip()
            
            priv_part = re.sub(r'\s+', ' ', priv_part)
            
            priv_list = re.split(r'\s*,\s*', priv_part)
            
            for priv in priv_list:
                priv = priv.strip()
                if priv:
                    if ' ' in priv:
                        if re.match(r'^ALL\s+PRIVILEGES$', priv, re.IGNORECASE):
                            privileges.append('ALL PRIVILEGES')
                        else:
                            privileges.append(priv)
                    else:
                        privileges.append(priv)
        
        if not privileges:
            for dp in GrantParser.DANGEROUS_PRIVILEGES:
                pattern = r'\b' + re.escape(dp) + r'\b'
                if re.search(pattern, sql_upper):
                    if dp not in privileges:
                        privileges.append(dp)
        
        return privileges
    
    @staticmethod
    def _extract_objects(sql_upper: str) -> List[str]:
        """
        从GRANT语句中提取操作对象
        
        Args:
            sql_upper: 大写的SQL文本
            
        Returns:
            对象列表
        """
        objects = []
        
        on_match = re.search(
            r'\bON\s+(.+?)\s+(?:TO|@|IDENTIFIED|WITH|$)',
            sql_upper,
            re.IGNORECASE | re.DOTALL
        )
        
        if on_match:
            obj_part = on_match.group(1).strip()
            obj_list = re.split(r'\s*,\s*', obj_part)
            for obj in obj_list:
                obj = obj.strip()
                if obj and obj not in objects:
                    objects.append(obj)
        
        if not objects:
            on_simple = re.search(r'\bON\s+([\w.*]+)', sql_upper, re.IGNORECASE)
            if on_simple:
                obj = on_simple.group(1).strip()
                if obj:
                    objects.append(obj)
        
        return objects
    
    @staticmethod
    def _extract_users(sql_upper: str) -> List[str]:
        """
        从GRANT语句中提取目标用户
        
        Args:
            sql_upper: 大写的SQL文本
            
        Returns:
            用户列表
        """
        users = []
        
        to_match = re.search(
            r'\bTO\s+(.+?)(?:\s+(?:IDENTIFIED|WITH|REQUIRE|$)|\s*;|$)',
            sql_upper,
            re.IGNORECASE | re.DOTALL
        )
        
        if to_match:
            user_part = to_match.group(1).strip()
            user_list = re.split(r'\s*,\s*', user_part)
            for user in user_list:
                user = user.strip()
                if user and user not in users:
                    users.append(user)
        
        return users
    
    @staticmethod
    def has_dangerous_grant(
        sql: str,
        forbidden_privileges: List[str] = None
    ) -> Dict[str, Any]:
        """
        检测GRANT语句是否包含危险权限
        
        Args:
            sql: SQL语句
            forbidden_privileges: 禁止的权限列表
            
        Returns:
            检测结果字典
        """
        if forbidden_privileges is None:
            forbidden_privileges = [
                "ALL",
                "ALL PRIVILEGES",
                "SUPER",
                "FILE",
                "PROCESS",
                "RELOAD",
                "SHUTDOWN",
                "CREATE TABLESPACE",
                "CREATE USER",
                "REPLICATION CLIENT",
                "REPLICATION SLAVE",
            ]
        
        result = GrantParser.parse_grant_statement(sql)
        
        if not result.is_grant_statement:
            return {
                "is_dangerous": False,
                "is_grant": False,
                "details": {},
            }
        
        dangerous_privileges = []
        
        if result.has_all_privileges:
            dangerous_privileges.append("ALL (ALL PRIVILEGES)")
        
        for priv in result.privileges:
            priv_upper = priv.upper()
            for forbidden in forbidden_privileges:
                forbidden_upper = forbidden.upper()
                if priv_upper == forbidden_upper:
                    if priv not in dangerous_privileges:
                        dangerous_privileges.append(priv)
                elif forbidden_upper == "ALL PRIVILEGES" and priv_upper == "ALL":
                    if "ALL (ALL PRIVILEGES)" not in dangerous_privileges:
                        dangerous_privileges.append("ALL (ALL PRIVILEGES)")
        
        if result.has_with_grant_option:
            dangerous_privileges.append("WITH GRANT OPTION")
        
        is_dangerous = len(dangerous_privileges) > 0
        
        return {
            "is_dangerous": is_dangerous,
            "is_grant": True,
            "dangerous_privileges": dangerous_privileges,
            "parse_result": result,
            "details": {
                "privileges": result.privileges,
                "objects": result.objects,
                "users": result.users,
                "has_all": result.has_all_privileges,
                "has_grant_option": result.has_with_grant_option,
            },
        }


class TautologyDetector:
    """恒真条件检测器"""
    
    def __init__(self, patterns: List[str] = None):
        """
        初始化恒真条件检测器
        
        Args:
            patterns: 自定义恒真条件模式列表
        """
        self.patterns = patterns or [
            r"1\s*=\s*1",
            r"TRUE\s*=\s*TRUE",
            r"'[^']*'\s*=\s*'[^']*'",
            r"NULL\s+IS\s+NULL",
            r"EXISTS\s*\(\s*SELECT\s+1\s*\)",
            r"1\s+IN\s*\(\s*1\s*\)",
        ]
    
    def detect(self, where_clause: str) -> Dict[str, Any]:
        """
        检测WHERE子句中是否包含恒真条件
        
        Args:
            where_clause: WHERE子句文本
            
        Returns:
            检测结果，包含是否发现恒真条件和详情
        """
        if not where_clause:
            return {"has_tautology": False, "details": []}
        
        where_upper = where_clause.upper()
        details = []
        
        for pattern in self.patterns:
            matches = re.finditer(pattern, where_upper, re.IGNORECASE)
            for match in matches:
                details.append({
                    "pattern": pattern,
                    "matched_text": match.group(),
                    "position": match.start(),
                })
        
        return {
            "has_tautology": len(details) > 0,
            "details": details,
        }
    
    def is_effectively_tautology(self, condition: str) -> bool:
        """
        检测WHERE条件是否实际上是恒真条件（即会匹配所有行）
        
        例如：
        - 1=1 → 是
        - WHERE 1=1 → 是
        - name = 'test' OR 1=1 → 是
        - id = 1 AND 1=1 → 否（因为有有效条件）
        
        Args:
            condition: WHERE条件文本（可能包含WHERE关键字）
            
        Returns:
            是否实际上是恒真条件
        """
        if not condition:
            return False
        
        cond_upper = condition.upper()
        
        cond_upper = re.sub(r"^\s*WHERE\s+", "", cond_upper, flags=re.IGNORECASE)
        
        if re.search(r"^\s*(NOT\s+)?\(?\s*1\s*=\s*1\s*\)?\s*$", cond_upper):
            return True
        
        if re.search(r"OR\s+(NOT\s+)?\(?\s*1\s*=\s*1\s*\)?", cond_upper):
            or_parts = re.split(r"\s+OR\s+", cond_upper, flags=re.IGNORECASE)
            for part in or_parts:
                part = part.strip().strip('()')
                if re.match(r"^\s*1\s*=\s*1\s*$", part):
                    return True
        
        if re.search(r"^\s*TRUE\s*$", cond_upper, re.IGNORECASE):
            return True
        
        return False


class SQLSecurityValidator:
    """SQL语句安全校验器"""
    
    def __init__(self, policy: Optional[SecurityPolicy] = None):
        """
        初始化校验器
        
        Args:
            policy: 安全策略配置，如果为None则使用默认策略
        """
        self.policy = policy or SecurityPolicy()
        self.tautology_detector = TautologyDetector(
            patterns=self.policy.tautology_patterns
        )
        self.preprocessor = SQLPreprocessor()
    
    def set_policy(self, policy: SecurityPolicy):
        """
        设置安全策略
        
        Args:
            policy: 新的安全策略
        """
        self.policy = policy
        self.tautology_detector = TautologyDetector(
            patterns=self.policy.tautology_patterns
        )
    
    def get_policy(self) -> SecurityPolicy:
        """获取当前安全策略"""
        return deepcopy(self.policy)
    
    def _determine_action_type(self, statement: exp.Expression, original_sql: str) -> ActionType:
        """
        确定SQL语句的操作类型
        
        Args:
            statement: 解析后的SQL语句对象
            original_sql: 原始SQL文本（用于辅助判断）
            
        Returns:
            操作类型
        """
        if GrantParser.is_grant_statement(original_sql):
            return ActionType.GRANT
        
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
            clean_sql = SQLPreprocessor.remove_sql_comments_aggressive(original_sql)
            sql_upper = clean_sql.upper()
            
            if sql_upper.startswith("REVOKE"):
                return ActionType.REVOKE
            elif sql_upper.startswith("COMMENT"):
                return ActionType.COMMENT
            else:
                return ActionType.OTHER
    
    def _extract_objects(self, statement: exp.Expression, original_sql: str) -> List[str]:
        """
        提取SQL语句中的操作对象（表名等）
        
        Args:
            statement: 解析后的SQL语句对象
            original_sql: 原始SQL文本（用于辅助提取）
            
        Returns:
            操作对象列表
        """
        objects = []
        
        try:
            tables = statement.find_all(exp.Table)
            for table in tables:
                table_name = table.name
                if table_name and table_name not in objects:
                    objects.append(table_name)
        except Exception:
            pass
        
        try:
            schemas = statement.find_all(exp.Schema)
            for schema in schemas:
                schema_name = schema.name
                if schema_name and schema_name not in objects:
                    objects.append(schema_name)
        except Exception:
            pass
        
        if not objects:
            sql_upper = original_sql.upper()
            
            grant_match = re.search(r'ON\s+([\w.*]+)', sql_upper)
            if grant_match:
                obj = grant_match.group(1)
                if obj not in objects:
                    objects.append(obj)
            
            table_match = re.search(
                r'(?:FROM|INTO|UPDATE|TABLE|JOIN)\s+([\w.]+)',
                sql_upper,
                re.IGNORECASE
            )
            if table_match and table_match.group(1) not in objects:
                objects.append(table_match.group(1))
        
        return objects
    
    def _has_where_clause(self, statement: exp.Expression) -> bool:
        """
        检查SQL语句是否有WHERE子句
        
        Args:
            statement: 解析后的SQL语句对象
            
        Returns:
            是否有WHERE子句
        """
        try:
            where = statement.find(exp.Where)
            return where is not None
        except Exception:
            return False
    
    def _get_where_clause(self, statement: exp.Expression) -> Optional[str]:
        """
        获取WHERE子句文本
        
        Args:
            statement: 解析后的SQL语句对象
            
        Returns:
            WHERE子句文本，如果没有则返回None
        """
        try:
            where = statement.find(exp.Where)
            if where:
                return where.sql(dialect="mysql")
        except Exception:
            pass
        return None
    
    def _check_forbidden_actions(self, stmt: SQLStatement) -> List[str]:
        """
        检查是否是禁止的操作类型
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        if stmt.action in self.policy.forbidden_actions:
            violations.append(
                f"禁止的操作类型: {stmt.action.value}"
            )
        return violations
    
    def _check_forbidden_objects(self, stmt: SQLStatement) -> List[str]:
        """
        检查是否操作了禁止的对象
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        for obj in stmt.objects:
            if obj in self.policy.forbidden_objects:
                violations.append(f"禁止操作的对象: {obj}")
            
            for pattern in self.policy.forbidden_object_patterns:
                if re.search(pattern, obj, re.IGNORECASE):
                    violations.append(
                        f"禁止操作的对象（匹配模式'{pattern}'）: {obj}"
                    )
        return violations
    
    def _check_missing_where(self, stmt: SQLStatement) -> List[str]:
        """
        检查需要WHERE子句的操作是否缺少WHERE
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        if stmt.action in self.policy.needs_where_clause:
            if not stmt.has_where:
                violations.append(
                    f"{stmt.action.value} 语句缺少WHERE限定条件"
                )
            elif stmt.has_tautology and self.policy.check_tautology:
                if self.tautology_detector.is_effectively_tautology(stmt.where_condition or ""):
                    violations.append(
                        f"{stmt.action.value} 语句的WHERE子句包含恒真条件，实际上等同于没有限定条件"
                    )
        return violations
    
    def _check_grant_privileges(self, stmt: SQLStatement) -> List[str]:
        """
        检查GRANT语句是否包含禁止的权限
        
        多层防御：
        1. 使用独立的GrantParser解析GRANT语句
        2. 不依赖外部SQL解析库的结果
        3. 即使注释穿插也能正确识别
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        
        grant_result = GrantParser.has_dangerous_grant(
            stmt.original,
            forbidden_privileges=self.policy.forbidden_grant_privileges
        )
        
        if grant_result["is_grant"]:
            if stmt.action != ActionType.GRANT:
                stmt.action = ActionType.GRANT
            
            if grant_result["is_dangerous"]:
                dangerous_privs = grant_result.get("dangerous_privileges", [])
                for priv in dangerous_privs:
                    violations.append(
                        f"禁止的GRANT权限: {priv}"
                    )
                
                details = grant_result.get("details", {})
                stmt.objects = details.get("objects", [])
        
        return violations
    
    def _check_tautology(self, stmt: SQLStatement) -> List[str]:
        """
        检查WHERE子句中的恒真条件
        
        注意：只有对需要WHERE子句的操作类型（如UPDATE、DELETE），
        恒真条件才被视为危险。SELECT等只读操作的恒真条件不被视为危险。
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        
        if stmt.action in self.policy.needs_where_clause:
            if self.policy.check_tautology and stmt.has_tautology:
                if self.tautology_detector.is_effectively_tautology(stmt.where_condition or ""):
                    violations.append(
                        f"{stmt.action.value} 语句的WHERE子句包含恒真条件，实际上等同于没有限定条件: {stmt.tautology_details}"
                    )
        
        return violations
    
    def _check_custom_rules(self, stmt: SQLStatement) -> List[str]:
        """
        检查自定义规则
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            违规列表
        """
        violations = []
        for rule in self.policy.custom_rules:
            rule_name = rule.get("name", "unnamed_rule")
            pattern = rule.get("pattern")
            message = rule.get("message", f"违反自定义规则: {rule_name}")
            severity = rule.get("severity", "dangerous")
            
            if pattern:
                if re.search(pattern, stmt.original, re.IGNORECASE | re.MULTILINE):
                    if severity == "dangerous":
                        violations.append(message)
        return violations
    
    def validate_statement(self, stmt: SQLStatement) -> SQLStatement:
        """
        校验单个SQL语句的安全性
        
        Args:
            stmt: SQL语句信息
            
        Returns:
            校验后的SQL语句信息（包含危险标记和警告信息）
        """
        violations = []
        
        violations.extend(self._check_forbidden_actions(stmt))
        violations.extend(self._check_forbidden_objects(stmt))
        violations.extend(self._check_missing_where(stmt))
        violations.extend(self._check_grant_privileges(stmt))
        violations.extend(self._check_tautology(stmt))
        violations.extend(self._check_custom_rules(stmt))
        
        stmt.policy_violations = violations
        
        if violations:
            stmt.is_dangerous = True
            stmt.risk_level = SecurityLevel.DANGEROUS
            stmt.warning_message = "; ".join(violations)
        
        return stmt
    
    def parse_sql(
        self, 
        sql_text: str,
        track_line_numbers: bool = True
    ) -> List[SQLStatement]:
        """
        解析SQL文本，提取所有操作动作和对象
        
        Args:
            sql_text: 原始SQL文本
            track_line_numbers: 是否追踪行号
            
        Returns:
            解析后的SQL语句列表
        """
        statements = []
        
        clean_sql = self.preprocessor.remove_sql_comments(sql_text)
        
        statements_with_lines = []
        if track_line_numbers:
            statements_with_lines = self.preprocessor.track_line_numbers(sql_text)
        
        try:
            parsed = parse(clean_sql, read="mysql")
            
            for idx, statement in enumerate(parsed):
                if statement is None:
                    continue
                
                original_sql = statement.sql(dialect="mysql")
                
                line_number = 1
                if statements_with_lines and idx < len(statements_with_lines):
                    line_number = statements_with_lines[idx]['start_line']
                
                action = self._determine_action_type(statement, original_sql)
                objects = self._extract_objects(statement, original_sql)
                has_where = self._has_where_clause(statement)
                where_condition = self._get_where_clause(statement)
                
                has_tautology = False
                tautology_details = None
                if has_where and where_condition and self.policy.check_tautology:
                    tautology_result = self.tautology_detector.detect(where_condition)
                    has_tautology = tautology_result["has_tautology"]
                    if has_tautology:
                        tautology_details = str(tautology_result["details"])
                
                sql_stmt = SQLStatement(
                    original=original_sql,
                    clean_sql=self.preprocessor.normalize_sql(original_sql),
                    action=action,
                    objects=objects,
                    has_where=has_where,
                    where_condition=where_condition,
                    has_tautology=has_tautology,
                    tautology_details=tautology_details,
                    line_number=line_number,
                )
                
                statements.append(sql_stmt)
                
        except errors.ParseError as e:
            sql_stmt = SQLStatement(
                original=sql_text,
                clean_sql=clean_sql,
                action=ActionType.OTHER,
                objects=[],
                is_dangerous=True,
                risk_level=SecurityLevel.WARNING,
                warning_message=f"SQL解析错误: {str(e)}",
                policy_violations=[f"SQL解析错误: {str(e)}"],
            )
            statements.append(sql_stmt)
        except Exception as e:
            sql_stmt = SQLStatement(
                original=sql_text,
                clean_sql=clean_sql,
                action=ActionType.OTHER,
                objects=[],
                is_dangerous=True,
                risk_level=SecurityLevel.WARNING,
                warning_message=f"解析过程异常: {str(e)}",
                policy_violations=[f"解析过程异常: {str(e)}"],
            )
            statements.append(sql_stmt)
            
        return statements
    
    def validate(self, sql_text: str) -> ValidationResult:
        """
        校验SQL文本的安全性
        
        Args:
            sql_text: 原始SQL文本
            
        Returns:
            校验结果
        """
        statements = self.parse_sql(sql_text)
        
        dangerous_statements = []
        safe_statements = []
        blocked_statements = []
        allowed_statements = []
        
        for stmt in statements:
            validated_stmt = self.validate_statement(stmt)
            
            if validated_stmt.is_dangerous:
                dangerous_statements.append(validated_stmt)
            else:
                safe_statements.append(validated_stmt)
        
        mode = self.policy.interception_mode
        
        if mode == InterceptionMode.BLOCK_ALL:
            if dangerous_statements:
                allowed = False
                blocked_statements = dangerous_statements
                allowed_statements = []
            else:
                allowed = True
                blocked_statements = []
                allowed_statements = safe_statements
                
        elif mode == InterceptionMode.BLOCK_DANGEROUS_ONLY:
            allowed = True
            blocked_statements = dangerous_statements
            allowed_statements = safe_statements
            
        elif mode == InterceptionMode.REPORT_ONLY:
            allowed = True
            blocked_statements = []
            allowed_statements = statements
        
        else:
            allowed = len(dangerous_statements) == 0
            blocked_statements = dangerous_statements if not allowed else []
            allowed_statements = safe_statements if allowed else []
        
        if allowed_statements:
            summary = f"允许执行 {len(allowed_statements)} 条语句"
            if blocked_statements:
                summary += f"，阻止 {len(blocked_statements)} 条危险语句"
        elif blocked_statements:
            summary = f"阻止 {len(blocked_statements)} 条危险语句，全部执行被取消"
        else:
            summary = f"所有 {len(statements)} 条SQL语句均通过安全校验"
        
        policy_summary = {
            "policy_name": self.policy.policy_name,
            "interception_mode": mode.value,
            "forbidden_actions": [a.value for a in self.policy.forbidden_actions],
            "needs_where_clause": [a.value for a in self.policy.needs_where_clause],
        }
        
        return ValidationResult(
            allowed=allowed,
            mode=mode,
            statements=statements,
            dangerous_statements=dangerous_statements,
            safe_statements=safe_statements,
            blocked_statements=blocked_statements,
            allowed_statements=allowed_statements,
            summary=summary,
            policy_summary=policy_summary,
        )


def validate_sql(
    sql_text: str,
    policy: Optional[SecurityPolicy] = None
) -> ValidationResult:
    """
    便捷函数：校验SQL文本的安全性
    
    Args:
        sql_text: 原始SQL文本
        policy: 安全策略配置（可选）
        
    Returns:
        校验结果
    """
    validator = SQLSecurityValidator(policy=policy)
    return validator.validate(sql_text)


def create_validator(policy: Optional[SecurityPolicy] = None) -> SQLSecurityValidator:
    """
    创建SQL安全校验器实例
    
    Args:
        policy: 安全策略配置（可选）
        
    Returns:
        SQL安全校验器实例
    """
    return SQLSecurityValidator(policy=policy)


if __name__ == "__main__":
    test_sql = """
    -- 这是一条注释
    SELECT * FROM users WHERE id = 1;
    
    /* 块注释 */
    DELETE FROM users;
    
    UPDATE orders SET status = 'processed' WHERE 1=1;
    
    DROP TABLE audit_logs;
    
    GRANT ALL ON database.* TO 'admin'@'localhost';
    
    INSERT INTO products (name, price) VALUES ('Test', 100);
    
    SELECT * FROM users WHERE name = 'test' OR 1=1;
    """
    
    print("=" * 70)
    print("使用默认策略测试")
    print("=" * 70)
    
    result = validate_sql(test_sql)
    
    print(f"\n拦截模式: {result.mode.value}")
    print(f"是否允许执行: {'是' if result.allowed else '否'}")
    print(f"总语句数: {len(result.statements)}")
    print(f"危险语句数: {len(result.dangerous_statements)}")
    print(f"阻止语句数: {len(result.blocked_statements)}")
    print(f"允许语句数: {len(result.allowed_statements)}")
    print(f"摘要: {result.summary}")
    
    if result.dangerous_statements:
        print("\n" + "=" * 70)
        print("危险语句详情:")
        print("=" * 70)
        for i, stmt in enumerate(result.dangerous_statements, 1):
            print(f"\n语句 {i} (行号: {stmt.line_number}):")
            print(f"  操作类型: {stmt.action.value}")
            print(f"  操作对象: {', '.join(stmt.objects) if stmt.objects else '无'}")
            print(f"  有WHERE子句: {'是' if stmt.has_where else '否'}")
            print(f"  恒真条件: {'是' if stmt.has_tautology else '否'}")
            print(f"  违规: {stmt.warning_message}")
            print(f"  原始SQL: {stmt.original}")
    
    print("\n" + "=" * 70)
    print("使用精准拦截模式测试 (BLOCK_DANGEROUS_ONLY)")
    print("=" * 70)
    
    policy = SecurityPolicy()
    policy.interception_mode = InterceptionMode.BLOCK_DANGEROUS_ONLY
    
    result2 = validate_sql(test_sql, policy=policy)
    
    print(f"\n拦截模式: {result2.mode.value}")
    print(f"是否允许执行: {'是' if result2.allowed else '否'}")
    print(f"阻止语句数: {len(result2.blocked_statements)}")
    print(f"允许语句数: {len(result2.allowed_statements)}")
    print(f"摘要: {result2.summary}")
    
    if result2.allowed_statements:
        print("\n允许执行的语句:")
        for i, stmt in enumerate(result2.allowed_statements, 1):
            print(f"  {i}. [{stmt.action.value}] {stmt.original[:60]}...")
    
    print("\n" + "=" * 70)
    print("可用的预定义策略:")
    print("=" * 70)
    print(f"  - 默认策略: SecurityPolicy()")
    print(f"  - 严格策略: SecurityPolicy.strict_policy()")
    print(f"  - 只读策略: SecurityPolicy.readonly_policy()")
    print(f"  - 审计模式: SecurityPolicy.audit_policy()")
    print("\n可用的拦截模式:")
    print(f"  - BLOCK_ALL: 发现任何危险语句则阻止全部执行")
    print(f"  - BLOCK_DANGEROUS_ONLY: 只阻止危险语句，允许安全语句执行")
    print(f"  - REPORT_ONLY: 只报告不拦截，全部允许执行")
