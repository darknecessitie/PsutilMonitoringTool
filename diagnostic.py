#!/usr/bin/env python3

import sys
import os
import platform
from pathlib import Path


def print_header(title):
    print(f"\n{'=' * 60}")
    print(f"🔍 {title}")
    print(f"{'=' * 60}")


def check_python_environment():
    print_header("Python Environment Check")
    print(f"Python version: {sys.version}")
    print(f"Python executable: {sys.executable}")
    print(f"Platform: {platform.system()} {platform.release()}")
    print(f"Architecture: {platform.machine()}")
    print(f"Current working directory: {os.getcwd()}")


def check_files():
    print_header("File Structure Check")
    required_files = [
        'main.py',
        'detector.py',
        'monitor.py',
        'logger.py',
        'config.py'
    ]

    current_dir = Path.cwd()
    print(f"Checking files in: {current_dir}")

    all_present = True
    for file in required_files:
        file_path = current_dir / file
        if file_path.exists():
            size = file_path.stat().st_size
            print(f"✓ {file} ({size} bytes)")
        else:
            print(f"✗ {file} - MISSING!")
            all_present = False

    return all_present


def check_dependencies():
    print_header("Dependencies Check")
    dependencies = [
        ('psutil', 'Process and system utilities'),
        ('re', 'Regular expressions (built-in)'),
        ('json', 'JSON handling (built-in)'),
        ('threading', 'Threading support (built-in)'),
        ('pathlib', 'Path utilities (built-in)'),
        ('hashlib', 'Hashing functions (built-in)'),
        ('urllib.parse', 'URL parsing (built-in)')
    ]

    all_deps_ok = True
    for dep, description in dependencies:
        try:
            __import__(dep)
            print(f"✓ {dep} - {description}")
        except ImportError as e:
            print(f"✗ {dep} - MISSING! ({e})")
            all_deps_ok = False

    return all_deps_ok


def test_imports():
    print_header("Module Import Test")

    sys.path.insert(0, os.getcwd())

    modules = ['config', 'detector', 'logger', 'monitor']
    import_results = {}

    for module in modules:
        try:
            print(f"Importing {module}...", end=' ')
            imported = __import__(module)
            print(f"✓ SUCCESS")
            import_results[module] = True
        except Exception as e:
            print(f"✗ FAILED: {e}")
            import_results[module] = False

    return all(import_results.values())


def test_basic_functionality():
    print_header("Basic Functionality Test")

    try:
        print("Testing Config class...", end=' ')
        from config import Config
        config = Config()
        print("✓ OK")

        print("Testing ThreatDetector class...", end=' ')
        from detector import ThreatDetector
        detector = ThreatDetector()
        result = detector.analyze('command', 'ls -la')
        print(f"✓ OK (result: {result[0]})")

        print("Testing SecurityLogger class...", end=' ')
        from logger_simple import SecurityLogger
        logger = SecurityLogger('test.log')
        logger.log_event({
            'timestamp': 123456789,
            'type': 'test',
            'data': 'test data',
            'threat_level': 'LEGITIMATE',
            'reason': 'test',
            'category': 'test'
        })
        logger.close()
        print("✓ OK")

        if os.path.exists('test.log'):
            os.remove('test.log')

        return True

    except Exception as e:
        print(f"✗ FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False


def run_minimal_test():
    print_header("Minimal Integration Test")

    try:
        sys.path.insert(0, os.getcwd())

        print("Creating minimal test instance...")
        from config import Config
        from detector import ThreatDetector
        from logger_simple import SecurityLogger

        config = Config()
        detector = ThreatDetector()
        logger = SecurityLogger(os.path.join(config.LOG_DIR, 'diagnostic_test.log'))

        print("Testing threat detection...")
        test_cases = [
            ('command', 'ls -la'),
            ('command', 'powershell -nop -w hidden'),
            ('url', 'https://www.google.com'),
            ('url', 'http://malware-samples.com/payload.exe')
        ]

        for event_type, data in test_cases:
            threat_level, reason, category = detector.analyze(event_type, data)
            print(f"  {event_type}: {data[:30]}... → {threat_level}")

            logger.log_event({
                'timestamp': 123456789,
                'type': event_type,
                'data': data,
                'threat_level': threat_level,
                'reason': reason,
                'category': category
            })

        logger.close()
        print("✓ Minimal test completed successfully!")
        return True

    except Exception as e:
        print(f"✗ Minimal test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def main():
    print("🛡️ MalCommandGuard Diagnostic Tool")
    print("This script will check if your system is ready to run MalCommandGuard")

    checks = [
        ("Python Environment", check_python_environment),
        ("Required Files", check_files),
        ("Dependencies", check_dependencies),
        ("Module Imports", test_imports),
        ("Basic Functionality", test_basic_functionality),
        ("Integration Test", run_minimal_test)
    ]

    results = {}
    for check_name, check_func in checks:
        try:
            if check_name == "Python Environment":
                check_func()
                results[check_name] = True
            else:
                results[check_name] = check_func()
        except Exception as e:
            print(f"✗ {check_name} check failed with exception: {e}")
            results[check_name] = False

    print_header("Diagnostic Summary")

    all_passed = True
    for check_name, passed in results.items():
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{status} {check_name}")
        if not passed:
            all_passed = False

    print(f"\nOverall Status: {'✓ READY' if all_passed else '✗ ISSUES FOUND'}")

    if all_passed:
        print("\n🎉 Your system appears ready to run MalCommandGuard!")
        print("Try running: python main.py")
    else:
        print("\n⚠️ Please fix the issues above before running MalCommandGuard")

        if not results.get("Required Files", True):
            print("\n📝 File Issues:")
            print("   - Make sure all .py files are in the same directory")
            print("   - Check file permissions")

        if not results.get("Dependencies", True):
            print("\n📦 Dependency Issues:")
            print("   - Install missing packages: pip install psutil")

        if not results.get("Module Imports", True):
            print("\n🔧 Import Issues:")
            print("   - Check for syntax errors in Python files")
            print("   - Verify file encoding (should be UTF-8)")


if __name__ == "__main__":
    main()