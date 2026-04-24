# -*- coding: latin-1 -*-
# -----------------------------------------------------------------------------
# Copyright 2024 Evan McClain <aeroevan@gmail.com>
#
# Licensed under the EUPL, Version 1.1 or - as soon they
# will be approved by the European Commission - subsequent
# versions of the EUPL (the "Licence");
# You may not use this work except in compliance with the
# Licence.
# You may obtain a copy of the Licence at:
#
# https://joinup.ec.europa.eu/software/page/eupl
#
# Unless required by applicable law or agreed to in
# writing, software distributed under the Licence is
# distributed on an "AS IS" basis,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
# express or implied.
# See the Licence for the specific language governing
# permissions and limitations under the Licence.
# -----------------------------------------------------------------------------
"""Device driver for the ACS ACR1552U contactless reader.

The ACR1552U is a PC/SC compliant contactless reader that connects via USB
and uses the USB CCID profile. All NFC operations go through PCSC 2.0 Part 3
Transparent Sessions (FF C2 commands) rather than direct chipset commands.

Two CCID message types are used:

- ``PC_to_RDR_Escape`` (0x6B) / ``RDR_to_PC_Escape`` (0x83): for proprietary
  escape commands (``E0 00 ...``).
- ``PC_to_RDR_XfrBlock`` (0x6F) / ``RDR_to_PC_DataBlock`` (0x80): for all
  PCSC APDU commands including Transparent Session (``FF C2 ...``).

Transparent Session function codes (byte at position P1 in FF C2 00 P1 ...):

- ``0x00``: Manage Session (start/stop/RF on/off)
- ``0x01``: Transparent Exchange (send/receive NFC frames)
- ``0x02``: Switch Protocol (activate tag at given RF layer)

==========  =======  ============
function    support  remarks
==========  =======  ============
sense_tta   yes      Type 1 (Topaz) Tags not supported
sense_ttb   yes
sense_ttf   yes
sense_dep   no
listen_tta  no
listen_ttb  no
listen_ttf  no
listen_dep  no
==========  =======  ============

"""
import nfc.clf
from . import device

import os
import errno
import struct
from binascii import hexlify

import logging
log = logging.getLogger(__name__)

# Transparent Exchange flag byte bit definitions:
#   bit 0: 0=hardware adds CRC TX,   1=no CRC TX
#   bit 1: 0=hardware checks CRC RX, 1=no CRC RX check (strip)
#   bit 2: 0=parity TX on,           1=parity TX off
#   bit 3: 0=parity RX check on,     1=parity RX check off
#   bit 4: 0=handle prologue,        1=ignore prologue
_FLAG_REQA = 0x17   # 7-bit TX (no CRC, no parity TX), parity RX on so device strips it
_FLAG_SDD  = 0x13   # no CRC TX/RX, parity on
_FLAG_SEL  = 0x10   # CRC TX+RX, parity on  (also TT4A)
_FLAG_TT2  = 0x12   # CRC TX, no CRC RX (manual check), parity on
_FLAG_TYPB = 0x1C   # CRC TX+RX, no parity (TypeB / FeliCa)

# Switch Protocol baud-rate constants
_BAUD_106 = 0x98
_BAUD_212 = 0x99
_BAUD_424 = 0x9A

# Manage Session sub-command tags
_SESSION_START  = 0x81
_SESSION_END    = 0x82
_SESSION_RF_OFF = 0x83
_SESSION_RF_ON  = 0x84


def _crc_a(data):
    crc = 0x6363
    for byte in bytearray(data):
        byte ^= crc & 0xFF
        byte ^= (byte << 4) & 0xFF
        crc = (crc >> 8) ^ (byte << 8) ^ (byte << 3) ^ (byte >> 4)
        crc &= 0xFFFF
    return bytes([crc & 0xFF, crc >> 8])


def init(transport):
    chipset = Chipset(transport)
    dev = Device(chipset)
    dev._vendor_name = transport.manufacturer_name
    dev._device_name = transport.product_name
    return dev


class Chipset(object):
    def __init__(self, transport):
        self.transport = transport
        log.debug("ACR1552U chipset init")

    def ccid_escape(self, data, timeout=1.0):
        """Send data via PC_to_RDR_Escape (0x6B) and return body after 10-byte header.

        All FF C2 Transparent Session commands go through this path.
        Raw ACS escape commands (E0 00 ...) also use this path; callers
        that need to strip the E1 response prefix must do so themselves.
        """
        frame = struct.pack("<BI5B", 0x6B, len(data), 0, 0, 0, 0, 0) + bytes(data)
        self.transport.write(bytearray(frame))
        frame = bytearray(self.transport.read(int(timeout * 1000)))
        if not frame or frame[0] != 0x83:
            log.error("ccid_escape: bad response type 0x%02x", frame[0] if frame else 0)
            raise IOError(errno.EIO, os.strerror(errno.EIO))
        return bytes(frame[10:])

    def ccid_xfr_block(self, data, timeout=1.0):
        """Send a PC_to_RDR_XfrBlock frame and return the body (after 10-byte header)."""
        frame = struct.pack("<BI5B", 0x6F, len(data), 0, 0, 0, 0, 0) + bytes(data)
        self.transport.write(bytearray(frame))
        frame = bytearray(self.transport.read(int(timeout * 1000)))
        if not frame or frame[0] != 0x80:
            log.error("ccid_xfr_block: bad response type 0x%02x", frame[0] if frame else 0)
            raise IOError(errno.EIO, os.strerror(errno.EIO))
        return bytes(frame[10:])

    @staticmethod
    def _parse_tlvs(data):
        """Parse BER-TLV encoded data into a tag→bytes dict.

        Handles 2-byte tags (first byte & 0x1F == 0x1F) and extended
        lengths prefixed with 0x81.
        """
        tlvs = {}
        i = 0
        while i < len(data):
            tag = data[i]
            i += 1
            if (tag & 0x1F) == 0x1F and i < len(data):
                tag = (tag << 8) | data[i]
                i += 1
            if i >= len(data):
                break
            length = data[i]
            i += 1
            if length == 0x81 and i < len(data):
                length = data[i]
                i += 1
            tlvs[tag] = bytes(data[i:i + length])
            i += length
        return tlvs

    def _parse_c0_and_tlvs(self, body):
        """Parse a Transparent Session APDU response.

        Every FF C2 response starts with a mandatory C0 element:
          C0 03 XX SW1 SW2
        followed by optional BER-TLV elements, then outer SW1 SW2 (always 90 00).

        Returns (ok, tlvs) where ok is True when XX=00, SW1=90, SW2=00.
        The C0 status bytes are stored in tlvs[0xC0] as (XX, SW1, SW2).
        """
        body = bytearray(body)
        if len(body) < 7 or body[0] != 0xC0 or body[1] != 0x03:
            log.error("_parse_c0_and_tlvs: unexpected body: %s", hexlify(body).decode())
            return False, {}
        ok = (body[2] == 0x00 and body[3] == 0x90 and body[4] == 0x00)
        if not ok:
            log.debug("C0 error: %02x %02x %02x", body[2], body[3], body[4])
        tlv_data = body[5:-2]
        tlvs = self._parse_tlvs(tlv_data)
        tlvs[0xC0] = bytes(body[2:5])
        return ok, tlvs

    def manage_session(self, tag, timeout=1.0):
        """Send a Manage Session command (FF C2 00 00 02 tag 00)."""
        cmd = bytearray([0xFF, 0xC2, 0x00, 0x00, 0x02, tag, 0x00])
        rsp = self.ccid_escape(cmd, timeout=timeout)
        return self._parse_c0_and_tlvs(rsp)

    def switch_protocol(self, rf, layer, baud=None, timeout=1.5):
        """Send a Switch Protocol command.

        rf values:    0x00=14443A, 0x01=14443B, 0x02=15693, 0x03=FeliCa
        layer values: 0x02=Part2 (Layer2), 0x03=Part3, 0x04=Part4
        baud values:  0x98=106k, 0x99=212k, 0x9A=424k (or None for default)
        """
        tlvs = bytearray()
        if baud is not None:
            tlvs += bytearray([0xFF, 0x6E, 0x03, 0x05, 0x01, baud])
        tlvs += bytearray([0x8F, 0x02, rf, layer])
        cmd = bytearray([0xFF, 0xC2, 0x00, 0x02, len(tlvs)]) + tlvs
        rsp = self.ccid_escape(cmd, timeout=timeout)
        return self._parse_c0_and_tlvs(rsp)

    def transparent_exchange(self, flag, data, timeout_s=0.5, numbit=0):
        """Send a Transparent Exchange command (FF C2 00 01 ...).

        flag:     transceive flag byte (see _FLAG_* constants)
        data:     bytes to transmit
        timeout_s: RF timeout in seconds (encoded as microseconds in TLV 5F46)
        numbit:   TX bit framing (0 = full byte = 8 bits)
        """
        timeout_us = max(1, int(timeout_s * 1_000_000))
        timeout_bytes = struct.pack("<I", timeout_us)
        tlvs = bytearray()
        tlvs += bytearray([0x90, 0x02, flag, 0x00])
        tlvs += bytearray([0x91, 0x01, numbit])
        tlvs += bytearray([0x5F, 0x46, 0x04]) + timeout_bytes
        tlvs += bytearray([0x95, len(data)]) + bytearray(data)
        cmd = bytearray([0xFF, 0xC2, 0x00, 0x01, len(tlvs)]) + tlvs
        # Device takes up to ~1s to return a C0 error even for short NFC timeouts.
        # Add a generous buffer on top of the requested NFC timeout.
        ccid_timeout = max(timeout_s, 0.5) + 2.0
        rsp = self.ccid_escape(cmd, timeout=ccid_timeout)
        return self._parse_c0_and_tlvs(rsp)


class Device(device.Device):
    def __init__(self, chipset):
        self.chipset = chipset
        self._chipset_name = "ACR1552U"
        self._session_active = False

    def close(self):
        self.mute()
        self.chipset.transport.close()

    def mute(self):
        if self._session_active:
            try:
                self.chipset.manage_session(_SESSION_RF_OFF)
                self.chipset.manage_session(_SESSION_END)
            except IOError:
                pass
            self._session_active = False

    def _start_sensing(self):
        if self._session_active:
            try:
                self.chipset.manage_session(_SESSION_END)
            except IOError:
                pass
            self._session_active = False
        self.chipset.manage_session(_SESSION_START)
        self.chipset.manage_session(_SESSION_RF_OFF)
        self.chipset.manage_session(_SESSION_RF_ON)
        self._session_active = True

    def sense_tta(self, target):
        """Discover a Type A Target at 106 kbps.

        Manually drives the ISO 14443-A anti-collision loop via Transparent
        Exchange because Switch Protocol only returns SAK (not ATQA or UID).
        Type 1 (Topaz) Tags are not supported.
        """
        if target.brty != '106A':
            message = "{0} does not support {1!r}"
            raise nfc.clf.UnsupportedTargetError(message.format(self, target.brty))

        self._start_sensing()

        # Switch to TypeA Layer2 (enables RF, no anti-collision)
        ok, _ = self.chipset.switch_protocol(rf=0x00, layer=0x02)
        if not ok:
            return None

        # REQA: 7-bit short frame, no CRC, no parity
        ok, tlvs = self.chipset.transparent_exchange(
            _FLAG_REQA, [0x26], timeout_s=0.03, numbit=7
        )
        if not ok or 0x97 not in tlvs:
            return None

        atqa = bytearray(tlvs[0x97])
        if len(atqa) != 2:
            return None

        # Type 1 Tag: ATQA bits 0-4 all zero → not supported
        if (atqa[0] & 0x1F) == 0x00:
            log.debug("sense_tta: Type 1 Tag not supported")
            return None

        uid = bytearray()
        sak = 0x00
        for sel_cmd in [0x93, 0x95, 0x97]:
            # Anti-collision: NVB=0x20, no CRC
            ok, tlvs = self.chipset.transparent_exchange(
                _FLAG_SDD, [sel_cmd, 0x20], timeout_s=0.03
            )
            if not ok or 0x97 not in tlvs:
                return None
            sdd_res = bytearray(tlvs[0x97])
            if len(sdd_res) != 5:
                return None

            # Select: NVB=0x70, full UID + BCC, hardware adds CRC
            sel_req = bytes([sel_cmd, 0x70]) + bytes(sdd_res)
            ok, tlvs = self.chipset.transparent_exchange(
                _FLAG_SEL, sel_req, timeout_s=0.1
            )
            if not ok or 0x97 not in tlvs:
                return None
            sak = bytearray(tlvs[0x97])[0]

            if sdd_res[0] == 0x88:  # cascade tag: UID continues at next level
                uid += sdd_res[1:4]
            else:
                uid += sdd_res[0:4]
                break

            if not (sak & 0x04):  # UID complete
                break

        log.debug(
            "sense_tta: atqa=%s uid=%s sak=%02x",
            hexlify(atqa).decode(), hexlify(uid).decode(), sak
        )
        return nfc.clf.RemoteTarget(
            "106A",
            sens_res=bytes(atqa),
            sdd_res=bytes(uid),
            sel_res=bytes([sak]),
        )

    def sense_ttb(self, target):
        """Discover a Type B Target at 106 kbps."""
        if target.brty != '106B':
            message = "{0} does not support {1!r}"
            raise nfc.clf.UnsupportedTargetError(message.format(self, target.brty))

        self._start_sensing()

        ok, tlvs = self.chipset.switch_protocol(rf=0x01, layer=0x03)
        if not ok:
            return None

        # 0x5F51 TLV contains ATQB/SENSB_RES data from the device
        atqb = tlvs.get(0x5F51, b'')
        if not atqb:
            return None

        log.debug("sense_ttb: sensb_res=%s", hexlify(atqb).decode())
        return nfc.clf.RemoteTarget("106B", sensb_res=bytes(atqb))

    def sense_ttf(self, target):
        """Discover a Type F Target at 212 or 424 kbps."""
        if target.brty not in ('212F', '424F'):
            message = "{0} does not support {1!r}"
            raise nfc.clf.UnsupportedTargetError(message.format(self, target.brty))

        self._start_sensing()

        baud = _BAUD_212 if target.brty == '212F' else _BAUD_424
        ok, tlvs = self.chipset.switch_protocol(rf=0x03, layer=0x03, baud=baud)
        if not ok:
            return None

        sensf_res = tlvs.get(0x5F51, b'')
        if not sensf_res:
            return None

        log.debug("sense_ttf: sensf_res=%s", hexlify(sensf_res).decode())
        return nfc.clf.RemoteTarget(target.brty, sensf_res=bytes(sensf_res))

    def sense_dep(self, target):
        """NFC-DEP is not supported by this device."""
        message = "{0} does not support sense_dep"
        raise nfc.clf.UnsupportedTargetError(message.format(self))

    def listen_tta(self, target, timeout):
        """Listen as Type A Target is not supported."""
        message = "{0} does not support listen as Type A Target"
        raise nfc.clf.UnsupportedTargetError(message.format(self))

    def listen_ttb(self, target, timeout):
        """Listen as Type B Target is not supported."""
        message = "{0} does not support listen as Type B Target"
        raise nfc.clf.UnsupportedTargetError(message.format(self))

    def listen_ttf(self, target, timeout):
        """Listen as Type F Target is not supported."""
        message = "{0} does not support listen as Type F Target"
        raise nfc.clf.UnsupportedTargetError(message.format(self))

    def listen_dep(self, target, timeout):
        """Listen as DEP Target is not supported."""
        message = "{0} does not support listen as DEP Target"
        raise nfc.clf.UnsupportedTargetError(message.format(self))

    def send_cmd_recv_rsp(self, target, data, timeout):
        """Exchange data with a remote target using Transparent Exchange.

        Flag selection:
        - TypeB / FeliCa: 0x1C (no parity, hardware CRC TX+RX)
        - TT2 (sel_res bits 5+6 == 0): 0x12 (hardware CRC TX, manual CRC RX)
        - TT4A: 0x10 (hardware CRC TX+RX, parity)
        """
        brty = target.brty

        if brty.endswith('B') or brty.endswith('F'):
            flag = _FLAG_TYPB
        elif target.sel_res is not None and (target.sel_res[0] & 0x60) == 0x00:
            flag = _FLAG_TT2
        else:
            flag = _FLAG_SEL  # TT4A

        # The device ignores 5F46 values below ~100ms and uses a long internal
        # retry instead, taking >2.5s before returning C0 error.  Clamp to 0.5s
        # minimum so that the device always returns promptly on tag absence.
        effective_timeout = max(timeout, 0.5)
        ok, tlvs = self.chipset.transparent_exchange(flag, data, timeout_s=effective_timeout)

        if not ok:
            raise nfc.clf.TimeoutError

        status = bytearray(tlvs.get(0x96, b'\x00\x00'))
        rsp_data = bytearray(tlvs.get(0x97, b''))

        if not rsp_data:
            raise nfc.clf.TimeoutError

        if flag == _FLAG_TT2:
            # Framing error (bit 3) with 1-byte response = 4-bit ACK/NAK
            if (status[0] & 0x08) and len(rsp_data) == 1:
                return rsp_data
            # Normal response: manually verify and strip 2-byte CRC-A
            if len(rsp_data) < 3:
                raise nfc.clf.TransmissionError
            if _crc_a(rsp_data[:-2]) != bytes(rsp_data[-2:]):
                raise nfc.clf.TransmissionError
            return rsp_data[:-2]

        if status[0] & 0x01:
            raise nfc.clf.TransmissionError
        if status[0] & 0x02:
            raise nfc.clf.TransmissionError

        return rsp_data

    def get_max_send_data_size(self, target):
        # Transparent Exchange overhead is 14 bytes + 2 for 95 TLV header
        return 239

    def get_max_recv_data_size(self, target):
        return 239
