"""Inventário OT/IoT — automação industrial, SOMENTE LEITURA (Fase 6, onda 1).

Fala os protocolos industriais e extrai IDENTIDADE (fabricante, modelo, firmware)
de forma segura. A regra de ouro é não perturbar o processo:

- SOMENTE LEITURA. Nunca escreve em PLC, nunca muda estado, nunca envia comando
  de escrita/controle. Só requisições de leitura de identidade.
- GENTIL. Uma conexão por vez por host, taxa baixa, timeout curto por host,
  aborta em qualquer anomalia (nunca levanta exceção).
- PASSIVO por padrão. Só identidade de leitura; qualquer passo mais fundo
  (enumeração de tópicos MQTT, leitura de registradores) fica para a onda 2.

Protocolos (onda 1): Modbus/502, Siemens S7comm/102, EtherNet-IP(CIP)/44818,
BACnet/47808 e MQTT/1883+8883. Sondas feitas à mão, sem bibliotecas pesadas.
"""
from __future__ import annotations

import asyncio
import ipaddress
import ssl
import struct

from app.collectors.base import CollectedFact, host_only
from app.config import settings

# porta -> (protocolo, rótulo funcional). UDP marcado à parte (BACnet).
_PROTO_PORT = {
    "modbus": 502,
    "s7": 102,
    "enip": 44818,
    "bacnet": 47808,     # UDP
    "mqtt": 1883,
    "mqtt_tls": 8883,
}
_LABEL = {
    "modbus": "Modbus TCP (PLC/controlador)",
    "s7": "Siemens S7comm (PLC)",
    "enip": "EtherNet/IP · CIP (automação)",
    "bacnet": "BACnet (automação predial)",
    "mqtt": "Broker MQTT (IoT)",
}


async def _read_exact(reader: asyncio.StreamReader, n: int, timeout: float) -> bytes | None:
    try:
        return await asyncio.wait_for(reader.readexactly(n), timeout)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
        return None


async def _tcp_send_recv(host: str, port: int, payload: bytes, timeout: float,
                         use_tls: bool = False, want: int = 512) -> bytes | None:
    """Abre UMA conexão TCP, envia um payload de LEITURA e lê a resposta.

    Nunca levanta: qualquer falha vira None (host apenas ignorado)."""
    writer = None
    try:
        ctx = None
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx), timeout)
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), timeout)
        try:
            data = await asyncio.wait_for(reader.read(want), timeout)
        except (asyncio.TimeoutError, OSError):
            data = b""
        return data
    except (asyncio.TimeoutError, OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                pass


def _ascii(b: bytes) -> str:
    return "".join(chr(x) if 32 <= x < 127 else "" for x in b).strip()


# --------------------------------------------------------------------------
# Modbus TCP (502) — Read Device Identification (FC 0x2B / MEI 0x0E), leitura.
# --------------------------------------------------------------------------
async def _probe_modbus(host: str, timeout: float) -> dict | None:
    # MBAP(txid=1,proto=0,len=5,unit=1) + PDU(FC=2B, MEI=0E, readcode=01, objid=00)
    req = struct.pack(">HHHB", 1, 0, 5, 1) + bytes([0x2B, 0x0E, 0x01, 0x00])
    resp = await _tcp_send_recv(host, 502, req, timeout)
    if not resp or len(resp) < 8:
        return None
    # Confirma eco de proto id 0 e transação; função 0x2B (ok) ou 0xAB (exceção).
    proto = struct.unpack(">H", resp[2:4])[0]
    fc = resp[7]
    if proto != 0 or fc not in (0x2B, 0xAB):
        return None
    out = {"protocol": "modbus", "port": 502, "confirmed": True}
    if fc == 0xAB:   # dispositivo Modbus, mas sem suporte a Read Device ID
        out["note"] = "Modbus ativo (sem identificação estendida)."
        return out
    # Objetos TLV a partir do offset: MBAP(7)+FC(1)+MEI(1)+readcode(1)+conf(1)+
    # more(1)+nextobj(1)+count(1) = 14
    try:
        count = resp[13]
        i = 14
        names = {0: "vendor", 1: "product", 2: "firmware", 4: "product", 5: "model"}
        for _ in range(count):
            if i + 2 > len(resp):
                break
            oid, olen = resp[i], resp[i + 1]
            val = _ascii(resp[i + 2:i + 2 + olen])
            if oid in names and val:
                out.setdefault(names[oid], val)
            i += 2 + olen
    except Exception:  # noqa: BLE001  parse tolerante
        pass
    return out


# --------------------------------------------------------------------------
# Siemens S7comm (102) — confirma ISO-TSAP/COTP (presença). Firmware fica p/ onda 2.
# --------------------------------------------------------------------------
def _cotp_cr(dst_tsap: int) -> bytes:
    # COTP Connection Request com src TSAP 0x0100 e dst TSAP variável (rack/slot).
    cotp = bytes([0xE0, 0x00, 0x00, 0x00, 0x01, 0x00])        # CR, dstref0, srcref1, class0
    cotp += bytes([0xC1, 0x02, 0x01, 0x00])                   # src TSAP 0x0100
    cotp += bytes([0xC2, 0x02]) + struct.pack(">H", dst_tsap)  # dst TSAP
    cotp += bytes([0xC0, 0x01, 0x0A])                         # tpdu size 1024
    cotp = bytes([len(cotp)]) + cotp
    tpkt = bytes([0x03, 0x00]) + struct.pack(">H", 4 + len(cotp))
    return tpkt + cotp


async def _probe_s7(host: str, timeout: float) -> dict | None:
    for tsap in (0x0102, 0x0100, 0x0101, 0x0200):   # rack0/slot2, 1200/1500, ...
        resp = await _tcp_send_recv(host, 102, _cotp_cr(tsap), timeout, want=256)
        if resp and len(resp) >= 6 and resp[0] == 0x03 and resp[5] == 0xD0:
            # COTP Connect Confirm (0xD0) -> ISO-TSAP/S7 presente.
            return {"protocol": "s7", "port": 102, "confirmed": True,
                    "note": "S7/ISO-TSAP respondeu (identidade detalhada na onda 2)."}
    return None


# --------------------------------------------------------------------------
# EtherNet/IP · CIP (44818) — encapsulation "List Identity" (0x63), leitura.
# --------------------------------------------------------------------------
async def _probe_enip(host: str, timeout: float) -> dict | None:
    # Cabeçalho de encapsulamento (24 bytes): cmd=0x63, len=0, handle=0, status=0,
    # contexto=0, options=0. Sem dados (List Identity não leva payload).
    req = struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)
    resp = await _tcp_send_recv(host, 44818, req, timeout)
    if not resp or len(resp) < 28:
        return None
    if struct.unpack("<H", resp[0:2])[0] != 0x0063:
        return None
    out = {"protocol": "enip", "port": 44818, "confirmed": True}
    try:
        # Após 24 de cabeçalho: item count(2). Item: type(2),len(2), depois:
        # encap ver(2), sockaddr(16), vendor(2), devtype(2), prodcode(2),
        # rev(2: major,minor), status(2), serial(4), prodname(SHORT_STRING), state(1)
        p = 24 + 2 + 2 + 2            # pula item count + item type + item len
        p += 2 + 16                   # encap version + sockaddr
        vendor_id = struct.unpack("<H", resp[p:p + 2])[0]; p += 2
        p += 2 + 2                    # device type + product code
        major, minor = resp[p], resp[p + 1]; p += 2
        p += 2 + 4                    # status + serial
        nlen = resp[p]; p += 1
        name = _ascii(resp[p:p + nlen])
        out["product"] = name or f"EtherNet/IP (vendor {vendor_id})"
        out["firmware"] = f"rev {major}.{minor}"
        out["vendor"] = str(vendor_id)
    except Exception:  # noqa: BLE001
        pass
    return out


# --------------------------------------------------------------------------
# BACnet (47808/UDP) — Who-Is -> I-Am, leitura (instância + vendor).
# --------------------------------------------------------------------------
async def _probe_bacnet(host: str, timeout: float) -> dict | None:
    # BVLC(Original-Unicast) + NPDU + APDU Who-Is (sem range).
    whois = bytes([0x81, 0x0A, 0x00, 0x0C, 0x01, 0x00, 0x10, 0x08])
    loop = asyncio.get_event_loop()
    got: list[bytes] = []
    done = loop.create_future()

    class _P(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            got.append(data)
            if not done.done():
                done.set_result(True)

        def error_received(self, exc):
            if not done.done():
                done.set_result(False)

    transport = None
    try:
        transport, _ = await asyncio.wait_for(
            loop.create_datagram_endpoint(_P, remote_addr=(host, 47808)), timeout)
        transport.sendto(whois)
        try:
            await asyncio.wait_for(done, timeout)
        except asyncio.TimeoutError:
            pass
    except (OSError, asyncio.TimeoutError, ValueError):
        return None
    finally:
        if transport is not None:
            try:
                transport.close()
            except OSError:
                pass
    if not got:
        return None
    data = got[0]
    # I-Am: confirma BVLC BACnet/IP (0x81) e APDU unconfirmed I-Am (0x10 0x00).
    if len(data) < 8 or data[0] != 0x81:
        return None
    out = {"protocol": "bacnet", "port": 47808, "confirmed": True}
    try:
        idx = data.find(b"\x10\x00")   # APDU unconfirmed-request, service I-Am
        if idx >= 0:
            out["note"] = "Dispositivo BACnet respondeu (I-Am)."
    except Exception:  # noqa: BLE001
        pass
    return out


# --------------------------------------------------------------------------
# MQTT (1883/8883) — CONNECT anônimo -> CONNACK, leitura. SEM subscribe (gentil).
# --------------------------------------------------------------------------
_MQTT_CONNECT = bytes([
    0x10, 0x15, 0x00, 0x04, 0x4D, 0x51, 0x54, 0x54, 0x04, 0x02, 0x00, 0x3C,
    0x00, 0x09]) + b"vulnscope"   # CONNECT, clean session, client id


async def _probe_mqtt(host: str, timeout: float, tls: bool) -> dict | None:
    port = 8883 if tls else 1883
    resp = await _tcp_send_recv(host, port, _MQTT_CONNECT, timeout, use_tls=tls, want=8)
    if not resp or len(resp) < 4 or resp[0] != 0x20:   # CONNACK
        return None
    rc = resp[3]
    out = {"protocol": "mqtt", "port": port, "confirmed": True}
    if rc == 0:
        out["note"] = ("Broker MQTT aceitou conexão ANÔNIMA (acesso sem senha)."
                       + (" Porta TLS." if tls else ""))
        out["anon_open"] = True
    else:
        rc_map = {4: "credencial inválida", 5: "não autorizado (exige senha)"}
        out["note"] = f"Broker MQTT presente ({rc_map.get(rc, f'código {rc}')})."
    return out


_PROBES = {
    "modbus": lambda h, t: _probe_modbus(h, t),
    "s7": lambda h, t: _probe_s7(h, t),
    "enip": lambda h, t: _probe_enip(h, t),
    "bacnet": lambda h, t: _probe_bacnet(h, t),
    "mqtt": lambda h, t: _probe_mqtt(h, t, tls=False),
    "mqtt_tls": lambda h, t: _probe_mqtt(h, t, tls=True),
}


def _is_public(host: str) -> bool:
    try:
        return not ipaddress.ip_address(host).is_private
    except ValueError:
        return True   # hostname (não-IP) -> trata como alcançável/externo


def _fact_from(host: str, info: dict) -> CollectedFact:
    proto = info["protocol"]
    label = _LABEL.get(proto, proto)
    ident = " · ".join(filter(None, [info.get("vendor") and f"vendor {info['vendor']}"
                                     if not info.get("product") else None,
                                     info.get("product"), info.get("firmware")]))
    title = f"Dispositivo OT exposto: {label}" + (f" — {ident}" if ident else "")
    public = _is_public(host)
    # OT alcançável já é notável; exposto em IP público/anônimo = crítico nesse mundo.
    if info.get("anon_open") or (public and proto in ("modbus", "s7", "enip")):
        sev = "high"
    elif public:
        sev = "high"
    else:
        sev = "medium"
    raw = f"{label} em {host}:{info.get('port')} — {info.get('note', 'identidade de leitura obtida')}"
    return CollectedFact(
        target=host, port=info.get("port"), service="ot", title=title, raw=raw,
        data={"source": "ot_scan", "protocol": proto, "ot": True,
              "vendor": info.get("vendor", ""), "product": info.get("product", ""),
              "firmware": info.get("firmware", ""), "note": info.get("note", ""),
              "anon_open": info.get("anon_open", False),
              "exposure": "público" if public else "interno",
              "severity_hint": sev})


class OtScanCollector:
    """Coletor de host: recebe IPs expandidos, roda em lote. SOMENTE LEITURA."""

    name = "ot_scan"

    async def run(self, targets: list[str], ports: list[int] | None = None, **kwargs):
        cancel_check = kwargs.get("cancel_check")
        on_tick = kwargs.get("on_tick")
        on_log = kwargs.get("on_log")
        steps = kwargs.get("steps")   # None = todos os protocolos

        def want(proto_step: str) -> bool:
            return steps is None or f"ot_scan:{proto_step}" in steps

        enabled = []
        for proto in ("modbus", "s7", "enip", "bacnet", "mqtt"):
            if want(proto):
                enabled.append(proto)
                if proto == "mqtt" and want("mqtt"):
                    enabled.append("mqtt_tls")   # 8883 acompanha o MQTT

        timeout = min(max(settings.scan_connect_timeout, 1.0), 4.0)
        # GENTIL: concorrência BAIXA entre hosts (teto 8). Dentro do host, os
        # protocolos são sondados em SÉRIE (uma conexão por vez).
        conc = max(1, min(settings.scan_max_concurrency, 8))
        sem = asyncio.Semaphore(conc)
        facts: list[CollectedFact] = []
        hosts = sorted({host_only(t) for t in targets if host_only(t)})

        async def one(host: str) -> None:
            async with sem:
                for proto in enabled:
                    if cancel_check is not None:
                        try:
                            if await cancel_check():
                                return
                        except Exception:  # noqa: BLE001
                            pass
                    try:
                        info = await _PROBES[proto](host, timeout)
                    except Exception:  # noqa: BLE001  nunca derruba a etapa
                        info = None
                    if info and info.get("confirmed"):
                        f = _fact_from(host, info)
                        facts.append(f)
                        if on_log:
                            try:
                                await on_log(f"OT: {f.title} ({host})")
                            except Exception:  # noqa: BLE001
                                pass

        chunk = max(conc, 16)
        for k in range(0, len(hosts), chunk):
            if cancel_check is not None:
                try:
                    if await cancel_check():
                        break
                except Exception:  # noqa: BLE001
                    pass
            await asyncio.gather(*(one(h) for h in hosts[k:k + chunk]))
            if on_tick is not None:
                try:
                    await on_tick()
                except Exception:  # noqa: BLE001
                    pass
        return facts
