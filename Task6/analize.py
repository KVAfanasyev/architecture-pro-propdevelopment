import json
import sys
import subprocess
import os
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import re

class KubernetesAuditAnalyzer:
    def __init__(self):
        self.suspicious_patterns = {
            'privileged_containers': r'privileged.*true',
            'dangerous_verbs': r'(create|update|patch|delete|exec)',
            'sensitive_resources': r'(secrets|serviceaccounts|clusterroles|clusterrolebindings|roles|rolebindings)',
            'sensitive_namespaces': r'(kube-system|default)',
            'pod_creation': r'pods.*create',
            'exec_command': r'subresource.*exec',
            'token_request': r'subresource.*token',
            'binding_operations': r'subresource.*binding',
            'sensitive_operations': r'(binding|exec|token|proxy|portforward)',
            'high_privilege_users': r'(system:masters|minikube-user)'
        }
        
        self.criticality_criteria = {
            'high': [
                'privileged_containers',
                'exec_command',
                'token_request',
                'binding_operations',
                'sensitive_operations'
            ],
            'medium': [
                'dangerous_verbs',
                'sensitive_resources',
                'sensitive_namespaces',
                'pod_creation',
                'high_privilege_users'
            ],
            'low': []
        }

    def fetch_audit_logs(self, depth: int = 100, output_file: str = None) -> str:
        """
        Получает аудит-логи из kube-apiserver с заданной глубиной
        """
        if output_file is None:
            output_file = f"audit_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        print(f"Получение аудит-логов из kube-apiserver (глубина: {depth} записей)...")
        
        try:
            # Команда для PowerShell (Windows)
            if sys.platform == "win32":
                cmd = [
                    'powershell', '-Command',
                    f'kubectl logs kube-apiserver-minikube -n kube-system | '
                    f'Select-String "audit.k8s.io/v1" | '
                    f'Select-Object -Last {depth} | '
                    f'Out-File -FilePath "{output_file}" -Encoding UTF8'
                ]
            # Команда для bash (Linux/macOS)
            else:
                cmd = f'kubectl logs kube-apiserver-minikube -n kube-system | grep "audit.k8s.io/v1" | tail -{depth} > {output_file}'
                
                if sys.platform != "win32":
                    cmd = ['bash', '-c', cmd]
            
            print(f"Выполнение команды: {' '.join(cmd) if isinstance(cmd, list) else cmd}")
            
            # Выполняем команду
            if sys.platform == "win32":
                result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            else:
                if isinstance(cmd, list):
                    result = subprocess.run(cmd, capture_output=True, text=True)
                else:
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode != 0:
                print(f"Ошибка выполнения команды: {result.stderr}")
                print("Проверьте доступность kubectl и kube-apiserver")
                return None
            
            print(f"Логи успешно сохранены в файл: {output_file}")
            
            # Проверяем размер файла
            if os.path.exists(output_file):
                file_size = os.path.getsize(output_file)
                print(f"Размер файла: {file_size} байт")
                
                # Читаем первые несколько строк для проверки
                with open(output_file, 'r', encoding='utf-8') as f:
                    first_lines = [next(f) for _ in range(min(3, depth)) if f]
                
                print(f"Пример первых записей:")
                for i, line in enumerate(first_lines):
                    print(f"  {i+1}. {line[:100]}...")
            
            return output_file
            
        except Exception as e:
            print(f"Ошибка при получении логов: {str(e)}")
            import traceback
            traceback.print_exc()
            return None

    def parse_audit_logs(self, filename: str) -> List[Dict[str, Any]]:
        """Парсит аудит-логи из файла с переносами строк в JSON"""
        events = []
        line_count = 0
        error_count = 0
        
        try:
            print(f"Чтение файла: {filename}")
            
            # Считываем весь файл
            with open(filename, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Разделяем по строкам
            lines = content.strip().split('\n')
            print(f"Найдено строк в файле: {len(lines)}")
            
            # Объединяем разорванные JSON-объекты
            json_objects = []
            current_object = ""
            brace_count = 0
            
            for i, line in enumerate(lines):
                line_count += 1
                line = line.strip()
                if not line:
                    continue
                
                current_object += line
                brace_count += line.count('{') - line.count('}')
                
                # Если количество скобок сбалансировано, значит объект завершен
                if brace_count == 0 and current_object:
                    json_objects.append(current_object)
                    current_object = ""
                elif brace_count < 0:
                    # Ошибка в структуре JSON
                    print(f"Ошибка баланса скобок в строке {i+1}")
                    error_count += 1
                    current_object = ""
                    brace_count = 0
            
            # Обрабатываем последний объект, если он есть
            if current_object and brace_count == 0:
                json_objects.append(current_object)
            
            print(f"Найдено JSON-объектов: {len(json_objects)}")
            
            # Парсим каждый объект
            for i, json_str in enumerate(json_objects):
                try:
                    event = json.loads(json_str)
                    events.append(event)
                except json.JSONDecodeError as e:
                    error_count += 1
                    if error_count <= 3:  # Покажем только первые 3 ошибки
                        print(f"Ошибка парсинга объекта {i+1}: {e}")
                        print(f"Начало объекта: {json_str[:100]}...")
                    continue
            
            print(f"Успешно распарсено событий: {len(events)}")
            print(f"Ошибок парсинга: {error_count}")
            
        except Exception as e:
            print(f"Ошибка чтения файла: {e}")
            import traceback
            traceback.print_exc()
        
        # Выведем пример первого события для проверки
        if events:
            print("\nПример первого события:")
            print(f"auditID: {events[0].get('auditID', 'N/A')}")
            print(f"verb: {events[0].get('verb', 'N/A')}")
            print(f"user: {events[0].get('user', {}).get('username', 'N/A')}")
            print(f"requestURI: {events[0].get('requestURI', 'N/A')[:100]}...")
        
        return events

    def calculate_criticality(self, event: Dict[str, Any]) -> str:
        """Определяет степень критичности события"""
        request_uri = event.get('requestURI', '')
        user = event.get('user', {})
        verb = event.get('verb', '')
        object_ref = event.get('objectRef', {})
        namespace = object_ref.get('namespace', '')
        
        score = 0
        
        # Проверяем высокоприоритетные паттерны
        for pattern in self.criticality_criteria['high']:
            if re.search(self.suspicious_patterns[pattern], request_uri, re.IGNORECASE):
                score += 3
        
        # Проверяем среднеприоритетные паттерны
        for pattern in self.criticality_criteria['medium']:
            if re.search(self.suspicious_patterns[pattern], request_uri, re.IGNORECASE):
                score += 2
        
        # Дополнительные проверки
        event_str = json.dumps(event).lower()
        
        if 'privileged' in event_str:
            score += 3
        
        # Проверяем группы пользователя
        user_groups = user.get('groups', [])
        if isinstance(user_groups, list):
            if 'system:masters' in user_groups:
                score += 2
        
        if verb in ['create', 'update', 'delete', 'patch']:
            score += 1
        
        if 'exec' in verb or 'token' in request_uri:
            score += 3
        
        # Создание ресурсов в системных неймспейсах
        if namespace in ['kube-system', 'default'] and verb in ['create', 'update', 'delete']:
            score += 2
        
        # Создание неймспейсов
        if object_ref.get('resource') == 'namespaces' and verb == 'create':
            score += 2
        
        # Создание подов
        if object_ref.get('resource') == 'pods' and verb == 'create':
            score += 2
        
        # Определяем уровень критичности
        if score >= 5:
            return 'high'
        elif score >= 3:
            return 'medium'
        else:
            return 'low'

    def is_suspicious_event(self, event: Dict[str, Any]) -> bool:
        """Определяет, является ли событие подозрительным"""
        criticality = self.calculate_criticality(event)
        
        request_uri = event.get('requestURI', '')
        user = event.get('user', {})
        verb = event.get('verb', '')
        object_ref = event.get('objectRef', {})
        namespace = object_ref.get('namespace', '')
        
        # События с высокой критичностью всегда подозрительны
        if criticality == 'high':
            return True
        
        # Проверяем на среднюю критичность с дополнительными условиями
        if criticality == 'medium':
            # Подозрительные операции с привилегированными пользователями
            user_groups = user.get('groups', [])
            if isinstance(user_groups, list) and 'system:masters' in user_groups:
                if verb in ['create', 'update', 'delete']:
                    return True
            
            # Подозрительные операции в системных неймспейсах
            if namespace in ['kube-system', 'default'] and verb in ['create', 'update', 'delete', 'patch']:
                return True
            
            # Создание неймспейсов
            if object_ref.get('resource') == 'namespaces' and verb == 'create':
                return True
            
            # Создание подов
            if object_ref.get('resource') == 'pods' and verb == 'create':
                return True
        
        # Проверяем конкретные подозрительные события из ваших логов
        username = user.get('username', '')
        
        # 1. Создание неймспейса secure-ops пользователем minikube-user
        if (username == 'minikube-user' and 
            object_ref.get('resource') == 'namespaces' and 
            verb == 'create'):
            return True
        
        # 2. Создание serviceaccount в secure-ops пользователем minikube-user
        if (username == 'minikube-user' and 
            namespace == 'secure-ops' and 
            object_ref.get('resource') == 'serviceaccounts' and 
            verb == 'create'):
            return True
        
        # 3. Создание pod в secure-ops пользователем minikube-user
        if (username == 'minikube-user' and 
            namespace == 'secure-ops' and 
            object_ref.get('resource') == 'pods' and 
            verb == 'create'):
            return True
        
        # 4. Любое действие пользователя с группой system:masters
        user_groups = user.get('groups', [])
        if isinstance(user_groups, list) and 'system:masters' in user_groups:
            if verb in ['create', 'update', 'delete']:
                return True
        
        return False

    def filter_security_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Фильтрует только события, подозрительные с точки зрения безопасности
        Возвращает только подозрительные события
        """
        print(f"\nФильтрация подозрительных событий безопасности из {len(events)} событий...")
        
        security_events = []
        for i, event in enumerate(events):
            if self.is_suspicious_event(event):
                security_events.append(event)
        
        print(f"Найдено подозрительных событий: {len(security_events)}")
        
        if security_events:
            print("\nКраткая информация о подозрительных событиях:")
            for i, event in enumerate(security_events[:5]):  # Показываем первые 5
                user = event.get('user', {})
                obj_ref = event.get('objectRef', {})
#                print(f"  {i+1}. {user.get('username', 'N/A')} -> {event.get('verb', 'N/A')} "
#                     f"{obj_ref.get('resource', 'N/A')} в {obj_ref.get('namespace', 'N/A')}")
            
            if len(security_events) > 5:
                print(f"  ... и еще {len(security_events) - 5} событий")
        
        return security_events

    def analyze_events(self, events: List[Dict[str, Any]], security_only: bool = False) -> List[Dict[str, Any]]:
        """
        Анализирует события и возвращает подозрительные
        
        Args:
            events: Список событий для анализа
            security_only: Если True, анализирует только события, подозрительные с точки зрения безопасности
        """
        if security_only:
            print(f"\nРежим анализа ТОЛЬКО подозрительных событий безопасности")
            events_to_analyze = self.filter_security_events(events)
        else:
            print(f"\nРежим анализа ВСЕХ событий")
            events_to_analyze = events
        
        suspicious_events = []
        print(f"Анализ {len(events_to_analyze)} событий...")
        
        for i, event in enumerate(events_to_analyze):
            if self.is_suspicious_event(event):
                event_info = self.extract_event_info(event)
                suspicious_events.append(event_info)
                
                # Выведем информацию о найденном подозрительном событии
                #if not security_only:  # В режиме security_only события уже были показаны
                #   print(f"\nНайдено подозрительное событие #{len(suspicious_events)}:")
                #    print(f"  auditID: {event.get('auditID', 'N/A')}")
                #    print(f"  user: {event.get('user', {}).get('username', 'N/A')}")
                #    print(f"  verb: {event.get('verb', 'N/A')}")
                #    print(f"  resource: {event.get('objectRef', {}).get('resource', 'N/A')}")
                #    print(f"  namespace: {event.get('objectRef', {}).get('namespace', 'N/A')}")
                #   print(f"  criticality: {event_info['criticality']}")
        
        return suspicious_events

    def extract_event_info(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Извлекает ключевую информацию о событии"""
        user = event.get('user', {})
        object_ref = event.get('objectRef', {})
        
        event_info = {
#            'auditID': event.get('auditID'),
            'stage': event.get('stage'),
            'timestamp': event.get('requestReceivedTimestamp'),
            'user': {
                'username': user.get('username'),
                'groups': user.get('groups', []),
#                'uid': user.get('uid')
            },
            'action': {
                'verb': event.get('verb'),
                'requestURI': event.get('requestURI'),
                'resource': object_ref.get('resource'),
                'namespace': object_ref.get('namespace'),
                'name': object_ref.get('name'),
                'subresource': object_ref.get('subresource')
            },
            'source': {
                'sourceIPs': event.get('sourceIPs', []),
                'userAgent': event.get('userAgent')
            },
            'response': {
                'code': event.get('responseStatus', {}).get('code'),
                'status': event.get('responseStatus', {}).get('status')
            },
            'annotations': event.get('annotations', {}),
            'criticality': self.calculate_criticality(event),
            'suspicious_reasons': self.get_suspicious_reasons(event)
        }
        
        return event_info

    def get_suspicious_reasons(self, event: Dict[str, Any]) -> List[str]:
        """Определяет причины, по которым событие считается подозрительным"""
        reasons = []
        request_uri = event.get('requestURI', '')
        user = event.get('user', {})
        verb = event.get('verb', '')
        object_ref = event.get('objectRef', {})
        namespace = object_ref.get('namespace', '')
        event_str = json.dumps(event).lower()
        
        # Проверяем различные паттерны
        if 'privileged' in event_str:
            reasons.append('Работа с привилегированными ресурсами')
        
        if verb in ['create', 'update', 'delete']:
            reasons.append(f'{verb.capitalize()} операция')
        
        user_groups = user.get('groups', [])
        if isinstance(user_groups, list) and 'system:masters' in user_groups:
            reasons.append('Действие пользователя с правами system:masters')
        
        if object_ref.get('resource') == 'namespaces' and verb == 'create':
            reasons.append('Создание нового неймспейса')
        
        if namespace == 'secure-ops':
            reasons.append('Действие в неймспейсе secure-ops')
        
        if object_ref.get('resource') == 'pods' and verb == 'create':
            reasons.append('Создание пода')
        
        if user.get('username') == 'minikube-user':
            reasons.append('Действие пользователя minikube-user')
        
        if not reasons:
            reasons.append('Общий анализ активности')
        
        return reasons

    def generate_report(self, filename: str = None, depth: int = 100, security_only: bool = False) -> Dict[str, Any]:
        """
        Генерирует полный отчет о подозрительных событиях
        
        Args:
            filename: Путь к файлу с логами
            depth: Глубина анализа
            security_only: Если True, анализирует только события, подозрительные с точки зрения безопасности
        """
        print("="*80)
        print(f"АНАЛИЗ АУДИТ-ЛОГОВ KUBERNETES")
        if security_only:
            print("РЕЖИМ: ТОЛЬКО подозрительные события безопасности")
        print("="*80)
        
        # Если файл не указан, получаем логи автоматически
        if filename is None:
            filename = self.fetch_audit_logs(depth=depth)
            if filename is None:
                print("Не удалось получить аудит-логи!")
                return None
        
        print(f"Файл: {filename}")
        print(f"Глубина анализа: {depth} записей")
        print("-"*80)
        
        # Парсим логи
        events = self.parse_audit_logs(filename)
        
        if not events:
            print("ПРЕДУПРЕЖДЕНИЕ: Не удалось загрузить события из файла!")
            return {
                'metadata': {
                    'filename': filename,
                    'analysis_time': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                    'analysis_depth': depth,
                    'security_only_mode': security_only,
                    'total_events': 0,
                    'suspicious_events': 0,
                    'summary_by_criticality': {'high': 0, 'medium': 0, 'low': 0}
                },
                'suspicious_events': [],
                'detailed_summary': {
                    'high_risk_events': [],
                    'medium_risk_events': [],
                    'low_risk_events': []
                }
            }
        
        # Анализируем события
        suspicious_events = self.analyze_events(events, security_only=security_only)
        
        # Группируем по критичности
        by_criticality = {'high': [], 'medium': [], 'low': []}
        for event in suspicious_events:
            by_criticality[event['criticality']].append(event)
        
        
        # Создаем отчет
        report = {
            'metadata': {
                'filename': filename,
                'analysis_time': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                'analysis_depth': depth,
                'security_only_mode': security_only,
                'total_events': len(events),
                'suspicious_events': len(suspicious_events),
                'summary_by_criticality': {
                    'high': len(by_criticality['high']),
                    'medium': len(by_criticality['medium']),
                    'low': len(by_criticality['low'])
                }
            },
#           'suspicious_events': suspicious_events,
            'detailed_summary': {
                'high_risk_events': by_criticality['high'],
                'medium_risk_events': by_criticality['medium'],
                'low_risk_events': by_criticality['low']
            }
        }
        
        return report

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Анализатор аудит-логов Kubernetes')
    parser.add_argument('--file', '-f', type=str, help='Путь к файлу с аудит-логами (если не указан, логи будут получены автоматически)')
    parser.add_argument('--depth', '-d', type=int, default=100, help='Количество записей для анализа (по умолчанию: 100)')
    parser.add_argument('--fetch-only', action='store_true', help='Только получить логи без анализа')
    parser.add_argument('--security-only', '-s', action='store_true', help='Анализировать только подозрительные с точки зрения безопасности события')
    
    args = parser.parse_args()
    
    try:
        analyzer = KubernetesAuditAnalyzer()
        
        # Режим только получения логов
        if args.fetch_only:
            print("Режим только получения логов...")
            filename = analyzer.fetch_audit_logs(depth=args.depth)
            if filename:
                print(f"Логи успешно сохранены в {filename}")
            return
        
        # Режим анализа
        if args.file:
            print(f"Анализ логов из файла: {args.file}")
            report = analyzer.generate_report(filename=args.file, depth=args.depth, security_only=args.security_only)
        else:
            print(f"Автоматическое получение и анализ логов (глубина: {args.depth})")
            report = analyzer.generate_report(depth=args.depth, security_only=args.security_only)
        
        if report is None:
            print("Не удалось создать отчет!")
            sys.exit(1)
        
        # Выводим отчет в формате JSON
        print("\n" + "="*80)
#        print("ОТЧЕТ О ПОДОЗРИТЕЛЬНЫХ СОБЫТИЯХ")
        if args.security_only:
            print("(режим анализа только событий безопасности)")
        print("="*80)
        
#        print(json.dumps(report, indent=2, ensure_ascii=False))
        
        # Дополнительная статистика
        print("\n" + "="*80)
        print("КРАТКАЯ СТАТИСТИКА:")
        print(f"Режим анализа: {'Только события безопасности' if args.security_only else 'Все события'}")
        print(f"Всего событий в логах: {report['metadata']['total_events']}")
        print(f"Подозрительных событий найдено: {report['metadata']['suspicious_events']}")
        print(f"Высокий риск: {report['metadata']['summary_by_criticality']['high']}")
        print(f"Средний риск: {report['metadata']['summary_by_criticality']['medium']}")
        print(f"Низкий риск: {report['metadata']['summary_by_criticality']['low']}")
        
        # Сохраняем отчет в файл
        mode_suffix = "_security_only" if args.security_only else ""
        output_filename = f"audit_report{mode_suffix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(output_filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\nПолный отчет сохранен в файл: {output_filename}")
        
    except Exception as e:
        print(f"Ошибка при анализе: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()