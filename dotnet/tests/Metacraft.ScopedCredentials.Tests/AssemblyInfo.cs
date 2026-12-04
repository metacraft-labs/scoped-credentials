// Test classes run in parallel; tests within a class run in order, because
// the classes that start servers (KeyCacheTests, RefusalTests) share them
// across their tests.

using Microsoft.VisualStudio.TestTools.UnitTesting;

[assembly: Parallelize(Workers = 0, Scope = ExecutionScope.ClassLevel)]
