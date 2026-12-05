# ru-asn-list

Автоматически поддерживаемый список российских ASN.

`ru_asn.list` содержит только строки вида `IP-ASN,<number>`.

```ini
[Rule]
RULE-SET,<URL_TO_ru_asn.list>,DIRECT
```

## chatgpt_voice.list

Автоматически обновляемый список IP-адресов OpenAI ChatGPT Voice из `https://openai.com/chatgpt-voice.json`.

`chatgpt_voice.list` содержит только канонические строки `IP-CIDR,<cidr>` (и `IP-CIDR6,<cidr>`, если OpenAI добавит IPv6) без политики и `no-resolve` внутри файла.

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/dennech/ru-asn-list/main/chatgpt_voice.list,AI-KZ,no-resolve
```

