"""
CYVERION 2.0 — Language Adapters Package
Exposes GLOBAL_ADAPTER_REGISTRY initialized with all 10 supported programming languages:
Python, JavaScript, TypeScript, Java, PHP, C, C++, Go, Ruby, and C#.
"""
from .base import BaseLanguageAdapter, LanguageFinding, AdapterRegistry
from .python_adapter import PythonAdapter
from .javascript_adapter import JavaScriptAdapter
from .java_adapter import JavaAdapter
from .php_adapter import PhpAdapter
from .c_cpp_adapter import CCppAdapter
from .go_adapter import GoAdapter
from .ruby_adapter import RubyAdapter
from .csharp_adapter import CSharpAdapter

GLOBAL_ADAPTER_REGISTRY = AdapterRegistry()
GLOBAL_ADAPTER_REGISTRY.register(PythonAdapter())
GLOBAL_ADAPTER_REGISTRY.register(JavaScriptAdapter())
GLOBAL_ADAPTER_REGISTRY.register(JavaAdapter())
GLOBAL_ADAPTER_REGISTRY.register(PhpAdapter())
GLOBAL_ADAPTER_REGISTRY.register(CCppAdapter())
GLOBAL_ADAPTER_REGISTRY.register(GoAdapter())
GLOBAL_ADAPTER_REGISTRY.register(RubyAdapter())
GLOBAL_ADAPTER_REGISTRY.register(CSharpAdapter())

__all__ = [
    "BaseLanguageAdapter",
    "LanguageFinding",
    "AdapterRegistry",
    "GLOBAL_ADAPTER_REGISTRY",
    "PythonAdapter",
    "JavaScriptAdapter",
    "JavaAdapter",
    "PhpAdapter",
    "CCppAdapter",
    "GoAdapter",
    "RubyAdapter",
    "CSharpAdapter",
]
