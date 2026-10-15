# PCAP Test Traffic Generator 🧪📡

[🇺🇦 Українська](#україна) | [🇬🇧 English](#english)

---

<a name="україна"></a>
## 🇺🇦 Опис проєкту

**PCAP Test Traffic Generator** — це невеликий скрипт на базі **Scapy** та **Python**, який створює синтетичний `.pcap` файл із трафіком, що імітує типові мережеві аномалії.

Це **демонстраційний приклад**: він показує, як програмно сформувати тестовий дамп для перевірки інструментів аналізу трафіку, IDS-правил та навчальних проєктів у сфері Network Forensics / SOC. Набір сценаріїв не фіксований: ви можете вільно додавати, видаляти або змінювати їх під свої задачі. Генератор добре працює в парі з [PCAP Statistics Extractor & Anomaly Detector](https://github.com/your-username/pcap-statistics-extractor).

> ⚠️ Усі IP-адреси вигадані (приватні діапазони та `203.0.113.0/24` з документаційного блоку RFC 5737). Реальний трафік у мережу **не відправляється**, пакети лише записуються у файл.

### 🚀 Основні можливості

* **Приклади сценаріїв аномалій:**
  1. Високий обсяг трафіку з однієї IP (потенційний DDoS).
  2. Сканування портів (одна IP → багато унікальних портів).
  3. SYN-флуд (багато пакетів із прапором `SYN`).
  4. Брутфорс SSH (багато спроб на порт 22).
  5. ICMP-флуд / Ping Sweep.
  6. Високий обсяг DNS-запитів (імітація тунелювання).
  7. Активність на небезпечному порту (Telnet, порт 23).
  8. Великі пакети (> 1500 байт, ознака ексфільтрації).
  9. Сплеск UDP-трафіку.
  10. Розподілена активність (багато унікальних джерел, ознака ботнету).
* **Безпечна генерація:** пакети створюються та записуються у файл, без відправлення в мережу.
* **Нуль налаштувань:** один запуск, і готовий `test_traffic.pcap`.
* **Легко розширювати:** кожен сценарій це окремий блок коду з коментарем.

> ℹ️ Не обов'язково, що аналізатор виявить усі сценарії одночасно: це залежить від його порогів та загального обсягу трафіку. Підлаштовуйте кількість пакетів під свої цілі.

### 📁 Структура проєкту

```text
pcap-test-generator/
├── generate_pcap.py   # Генератор тестового трафіку
├── test_traffic.pcap  # Створюється після запуску
└── README.md
```

### 📦 Встановлення

1. Клонуйте репозиторій:
```bash
   git clone https://github.com/your-username/pcap-test-generator.git
   cd pcap-test-generator
```

2. Встановіть залежність:
```bash
   pip install scapy
```

> **Вимоги:** Python 3.7+ та бібліотека `scapy`.

### ⚙️ Використання

Запустіть генератор:

```bash
python generate_pcap.py
```

Буде створено файл `test_traffic.pcap` у поточній директорії. Після цього його можна передати аналізатору:

```bash
python script.py -f test_traffic.pcap
```

### 🖥️ Приклад виводу

```text
[*] Generating test PCAP file: test_traffic.pcap...
[+] Successfully generated test_traffic.pcap with 335 test packets!
[+] You can now run your analyzer: python script.py -f test_traffic.pcap
```

### 🧩 Налаштування сценаріїв

Щоб змінити інтенсивність сценарію, змініть кількість пакетів у відповідному циклі `for`. Наприклад, для сильнішого SYN-флуду:

```python
for _ in range(200):
    packets.append(
        IP(src="192.168.1.50", dst="192.168.1.1") / TCP(dport=80, flags="S")
    )
```

### ⚠️ Застереження

Інструмент призначений лише для навчання та тестування. Згенерований файл не містить шкідливого коду, проте імітує патерни атак, тому не завантажуйте його в продуктивні системи моніторингу без попередження команди.

---

<a name="english"></a>
## 🇬🇧 Project Description

**PCAP Test Traffic Generator** is a small script built with **Scapy** and **Python** that creates a synthetic `.pcap` file simulating common network anomalies.

It is a **demonstration example**: it shows how to programmatically craft a test capture for traffic analysis tools, IDS rules, and learning projects in Network Forensics / SOC. The set of scenarios is not fixed: feel free to add, remove, or modify them for your needs. It pairs well with [PCAP Statistics Extractor & Anomaly Detector](https://github.com/your-username/pcap-statistics-extractor).

> ⚠️ All IP addresses are fictional (private ranges and the `203.0.113.0/24` documentation block from RFC 5737). **No real traffic is sent** to the network, packets are only written to a file.

### 🚀 Key Features

* **Example anomaly scenarios:**
  1. High traffic volume from a single IP (potential DDoS).
  2. Port scanning (one IP → many unique ports).
  3. SYN flood (many packets with the `SYN` flag).
  4. SSH brute force (many attempts on port 22).
  5. ICMP flood / Ping sweep.
  6. High DNS query volume (tunneling simulation).
  7. Risky port activity (Telnet, port 23).
  8. Large packets (> 1500 bytes, exfiltration indicator).
  9. UDP traffic spike.
  10. Distributed activity (many unique sources, botnet signal).
* **Safe Generation:** packets are crafted and written to disk, never sent over the network.
* **Zero Configuration:** one command and you get a ready `test_traffic.pcap`.
* **Easily Extensible:** each scenario is a separate, commented code block.

> ℹ️ Your analyzer will not necessarily detect every scenario at once: it depends on its thresholds and the overall traffic volume. Tune the packet counts to fit your goals.

### 📁 Project Structure

```text
pcap-test-generator/
├── generate_pcap.py   # Test traffic generator
├── test_traffic.pcap  # Created after running
└── README.md
```

### 📦 Installation

1. Clone the repository:
```bash
   git clone https://github.com/your-username/pcap-test-generator.git
   cd pcap-test-generator
```

2. Install the dependency:
```bash
   pip install scapy
```

> **Requirements:** Python 3.7+ and the `scapy` library.

### ⚙️ Usage

Run the generator:

```bash
python generate_pcap.py
```

This creates `test_traffic.pcap` in the current directory. You can then feed it to the analyzer:

```bash
python script.py -f test_traffic.pcap
```

### 🖥️ Example Output

```text
[*] Generating test PCAP file: test_traffic.pcap...
[+] Successfully generated test_traffic.pcap with 335 test packets!
[+] You can now run your analyzer: python script.py -f test_traffic.pcap
```

### 🧩 Customizing Scenarios

To change the intensity of a scenario, adjust the packet count in the corresponding `for` loop. For example, for a stronger SYN flood:

```python
for _ in range(200):
    packets.append(
        IP(src="192.168.1.50", dst="192.168.1.1") / TCP(dport=80, flags="S")
    )
```

### ⚠️ Disclaimer

This tool is intended for educational and testing purposes only. The generated file contains no malicious code but mimics attack patterns, so do not load it into production monitoring systems without notifying your team.

---

## 🛡️ License / Ліцензія

This project is open-source and available under the [MIT License](LICENSE).
Проєкт має відкритий вихідний код і поширюється за ліцензією [MIT](LICENSE).