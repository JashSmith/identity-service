# syntax=docker/dockerfile:1
# Generic multi-stage build for a host project. Build with:
#   docker build -f deploy/compose/Dockerfile \
#     --build-arg PROJECT=src/Hosts/Identity.Gateway \
#     --build-arg ENTRY_ASSEMBLY=Identity.Gateway \
#     -t identity-gateway .
ARG PROJECT=src/Hosts/Identity.Gateway
ARG ENTRY_ASSEMBLY=Identity.Gateway
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
# Arguments declared before FROM are not visible inside a stage; declare them again.
ARG PROJECT
WORKDIR /src
COPY . .
RUN dotnet publish "$PROJECT" -c Release -o /app /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
ARG ENTRY_ASSEMBLY=Identity.Gateway
ENV ENTRY_ASSEMBLY=${ENTRY_ASSEMBLY}
ENV ASPNETCORE_URLS=http://+:8080
COPY --from=build /app .
ENTRYPOINT ["sh", "-c", "exec dotnet /app/${ENTRY_ASSEMBLY}.dll"]
