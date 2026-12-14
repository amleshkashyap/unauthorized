FROM eclipse-temurin:17-jre-alpine
RUN addgroup -S sentinel && adduser -S -G sentinel -u 10001 sentinel
WORKDIR /opt/sentinel
COPY target/sentinel-agent-0.1.0-SNAPSHOT.jar /opt/sentinel/sentinel-agent.jar
USER 10001:10001
ENV SENTINEL_BIND=0.0.0.0 SENTINEL_PORT=9417 SENTINEL_MANAGEMENT_PORT=9418 SENTINEL_MANAGEMENT_BIND=127.0.0.1
EXPOSE 9417
ENTRYPOINT ["java","-XX:MaxRAMPercentage=65.0","-jar","/opt/sentinel/sentinel-agent.jar"]
