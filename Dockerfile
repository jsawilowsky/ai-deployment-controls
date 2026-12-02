# Egress probe image. Drop it into the network of the system under test:
#   docker build -t adc-egress .
#   docker run --rm --network <network-under-test> adc-egress
# The result is printed as JSON on stdout; redirect it into results/ to merge it.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY controls ./controls
RUN pip install --no-cache-dir . && useradd --system --uid 10001 probe

USER probe
ENV ADC_NO_BANNER=1
ENTRYPOINT ["controls"]
CMD ["egress", "--json"]
