FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt requirements.txt
RUN pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple

COPY start.sh start.sh
COPY app.py app.py
RUN chmod +x start.sh

EXPOSE 5000

CMD ["bash", "./start.sh"]