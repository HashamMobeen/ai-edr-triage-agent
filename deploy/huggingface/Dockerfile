# Hugging Face Docker Space for the public demo. Installs a release (tag or commit) from GitHub,
# so this folder (this file and README.md) is all the Space needs.
FROM python:3.12-slim

ARG VERSION=v1.1.0
RUN useradd --create-home --uid 1000 user
USER user
ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /home/user/app

RUN pip install --user \
    "https://github.com/HashamMobeen/ai-edr-triage-agent/archive/${VERSION}.tar.gz"

# Synthetic demo data with verdicts saved from qwen2.5:7b-instruct; the rest are triaged
# by the offline rule echo, because the free Space has no GPU. Decisions are also sent to
# the built-in mock webhook so its output can be inspected at /mock/webhook.
# Set APP_API_KEY as a Space secret to require a key for triage and decisions.
ENV DEMO_MODE=true \
    LLM_PROVIDER=fake \
    DATABASE_PATH=/home/user/app/data/triage.db \
    WEBHOOK_URL=http://127.0.0.1:7860/mock/webhook

EXPOSE 7860
CMD ["uvicorn", "triage.api.main:app", "--host", "0.0.0.0", "--port", "7860", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
