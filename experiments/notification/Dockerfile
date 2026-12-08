FROM python:3.11-slim
WORKDIR /experiment
COPY src/noticer_core ./noticer_core
COPY tools/run_notification_study.py ./run_notification_study.py
ENV PYTHONPATH=/experiment PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
ENTRYPOINT ["python", "run_notification_study.py"]
