# C# Skills

Навыки для AI-агентов, работающих с C# и .NET, а также универсальное инженерное ревью. Формат совместим с [skills CLI](https://github.com/vercel-labs/skills).

## Установка

Выбрать навыки и агента интерактивно:

```sh
npx skills add csharp-ru/skills
```

Установить отдельный навык можно с `--skill`. Например, C# Feature Development глобально:

```sh
npx skills add csharp-ru/skills --skill csharp-feature-development --global
```

Установить C# Backend Review глобально:

```sh
npx skills add csharp-ru/skills --skill csharp-backend-review --global
```

Установить универсальное инженерное ревью глобально:

```sh
npx skills add csharp-ru/skills --skill csharp-ru-engineering-review --global
```

Для конкретного агента можно добавить `--agent codex` или выбрать его в интерактивном меню. Без `--global` навык устанавливается в текущий проект.

## Локальная память ревью

Общий навык [review-memory](https://github.com/Angular-RU/skills/tree/main/skills/review-memory) использует Python 3.10+ и SQLite для Angular, C# и общих инженерных проверок. Установи его отдельно из Angular-RU/skills. До его установки C#-навыки работают без памяти.

```sh
npx skills add Angular-RU/skills --skill review-memory --global
```

В нужном Git-проекте попроси агента включить локальную память ревью и сохранять обезличенные уроки. По умолчанию запись отключена. База хранится вне проекта в домашнем каталоге без шифрования. Подтвержденное улучшение и независимый контроль активируют подсказку. Ошибка отключает ее. Встроенный экспорт в библиотеку Google Harness² опционален. После отдельного включения автоматического режима Harness² сравнивает варианты правила через Claude Code, совместимый CLI или Ollama. Можно включить локальный опрос GitHub PR и GitLab MR после закрытия или слияния. Для обучения используются синтетические примеры. Тексты обсуждений и записи локальной памяти не включаются в запросы к модели. Для обучения нужны Python 3.12 с Harness² и один настроенный провайдер. Настройка, ограничения и команды описаны в [review-memory](https://github.com/Angular-RU/skills/tree/main/skills/review-memory). Без этой настройки память работает без модели.

## Обновление

```sh
npx skills update csharp-backend-review --global
```

Обновить все глобально установленные навыки:

```sh
npx skills update --global
```

## Доступные навыки

| Навык | Назначение |
| --- | --- |
| [csharp-feature-development](skills/csharp-feature-development/SKILL.md) | Preflight, минимальная реализация и self-review backend-фичи с учетом правил команды. |
| [csharp-backend-review](skills/csharp-backend-review/SKILL.md) | Ревью C#/.NET backend: сложность, адаптеры, SQL, DI, контракты, тесты и готовность к review. |
| [csharp-ru-engineering-review](skills/csharp-ru-engineering-review/SKILL.md) | Независимое ревью полного diff: требования, обоснованность компонентов, overengineering, доказательства и готовность к PR/MR. |

## Использование

Например, в Codex:

```text
$csharp-feature-development изучи проект, подготовь минимальный план и реализуй новую backend-фичу
$csharp-backend-review проверь текущий diff перед code review
$csharp-ru-engineering-review проверь весь diff перед MR, только анализ
```

Навыки учитывают правила репозитория и не требуют одинаковой архитектуры от всех проектов. Разработка не заменяет независимое ревью. Сам навык не дает разрешение на commit, push или публикацию ответов от имени пользователя.

## Проверка навыков

[Парные сценарии приемки](evals/README.md) проверяют обнаружение дефектов и ложные срабатывания на корректных вариантах.

## Добавление навыков

Создайте `skills/<skill-name>/SKILL.md` с YAML-полями `name` и `description`. Имя каталога должно совпадать с `name`. Дополнительные материалы размещайте рядом с навыком и ссылайтесь на них из `SKILL.md`.

Публикуйте общие рекомендации без внутренних ссылок, персональных данных и деталей закрытых проектов.

## Проверка безопасности навыков

Каждый PR проходит проверку структуры, ссылок файловой системы, нескольких распространенных форматов секретов и локальную инвентаризацию Snyk Agent Scan. Для Python дополнительно запускается Bandit с порогом Medium. Эти проверки не выполняют код навыков.

Для облачного анализа добавь отдельный секрет Actions `SNYK_TOKEN` с минимальными правами. Внутренние PR и ручной запуск отправляют содержимое публичного каталога `skills/` в Snyk. Не добавляй туда закрытые материалы. Отсутствие токена, ошибка сервиса, неполное покрытие или обнаруженный риск блокируют облачную проверку. Для PR из форков выполняется только локальная часть без секрета. После проверки изменений сопровождающий может запустить workflow вручную на доверенной ветке. Не запускай с секретом непроверенные изменения workflow или проверяющего скрипта.

Оценки каталога skills.sh обновляются отдельно. Локальная инвентаризация не присваивает рейтинг риска.

## Защитная приемка .NET

[csharp-security-audit](skills/csharp-security-audit/SKILL.md) содержит профиль диагностики SDK и запуска тестов. Общий execution-harness устанавливается отдельно. При миграции замени старую копию csharp-security-audit из Angular-RU, проверь источник активной установки.

```sh
npx skills add Angular-RU/skills --skill execution-harness --global
npx skills add csharp-ru/skills --skill csharp-security-audit --global
```
