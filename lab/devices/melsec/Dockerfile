# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS build
WORKDIR /src
ADD --checksum=sha256:7c3004a12ca8989a687911728a2f13fd7b2401826fd492b4ee0ccfa56e37c54d \
    https://codeload.github.com/fa-yoshinobu/plc-sim-slmp-dotnet/tar.gz/d50d9e769108ea2c8e264698c6849e7fbc4c5b11 /tmp/plc-sim.tar.gz
RUN tar -xzf /tmp/plc-sim.tar.gz --strip-components=1 \
    && dotnet publish src/PlcSim.Slmp.Host -c Release --no-self-contained -o /app \
    && cp LICENSE /app/PLC-Sim-LICENSE

FROM mcr.microsoft.com/dotnet/aspnet:10.0.14@sha256:1a48394b6f29d3a32c79d9edecd4abda0ecbe8776d567dbfc4590ed6979c740c
WORKDIR /app
COPY --from=build /app/ ./
USER $APP_UID
ENTRYPOINT ["dotnet", "PlcSim.Slmp.Host.dll", "--config", "/plc.json"]
