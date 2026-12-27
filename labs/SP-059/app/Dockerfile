FROM python:3.14-alpine
RUN pip install --no-cache-dir --disable-pip-version-check -q pg8000==1.31.8
COPY app.py /app.py
USER 10001
EXPOSE 8080
CMD ["python", "-u", "/app.py"]
