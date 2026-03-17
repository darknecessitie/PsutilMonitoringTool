#!/usr/bin/env python3


import os
import json
import time
import threading
from datetime import datetime
from pathlib import Path


class SecurityLogger:

    def __init__(self, log_file_path: str):
        self.log_file_path = self._safe_path(log_file_path)
        self.lock = threading.Lock()
        self.event_count = 0

        log_dir = os.path.dirname(self.log_file_path)
        if log_dir:
            Path(log_dir).mkdir(parents=True, exist_ok=True)

        try:
            with open(self.log_file_path, 'a') as f:
                pass
            print(f"[INFO] Logger ready: {self.log_file_path}")
        except Exception as e:
            print(f"[WARNING] Log write test failed: {e}")

    def _safe_path(self, path):
        try:
            safe_path = os.path.abspath(path)
            if not safe_path.endswith('.log'):
                safe_path += '.log'
            return safe_path
        except:
            return os.path.join(os.getcwd(), 'malguard_simple.log')

    def log_event(self, event_record):
        try:
            entry = {
                'time': datetime.now().isoformat(),
                'threat': event_record.get('threat_level', 'UNKNOWN'),
                'type': event_record.get('type', 'unknown'),
                'reason': event_record.get('reason', '')[:200],
                'data_preview': str(event_record.get('data', ''))[:100]
            }

            with self.lock:
                with open(self.log_file_path, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(entry, separators=(',', ':')) + '\n')
                    f.flush()

                self.event_count += 1

        except Exception as e:
            print(f"[LOG ERROR] {e}")

    def log_error(self, message):
        try:
            entry = {
                'time': datetime.now().isoformat(),
                'type': 'error',
                'message': str(message)[:300]
            }

            with open(self.log_file_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry, separators=(',', ':')) + '\n')
                f.flush()

        except:
            print(f"[ERROR] {message}")

    def close(self):
        print(f"[INFO] Logger closed. Events: {self.event_count}")

    def get_log_stats(self):
        return {
            'log_file': self.log_file_path,
            'events_logged': self.event_count,
            'file_exists': os.path.exists(self.log_file_path)
        }
