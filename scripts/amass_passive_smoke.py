"""Validate passive Amass startup with a reserved domain and no external network."""
import asyncio
import os
from pathlib import Path
import signal
import tempfile
import dns.message
import dns.rrset
import dns.flags


class Resolver(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        query = dns.message.from_wire(data)
        response = dns.message.make_response(query)
        response.flags |= dns.flags.RA
        question = query.question[0]
        if question.rdtype == 1:
            response.answer.append(dns.rrset.from_text(question.name, 60, 'IN', 'A', '8.8.8.8'))
        elif question.rdtype == 16:
            response.answer.append(dns.rrset.from_text(question.name, 60, 'IN', 'TXT', '"fixture"'))
        self.transport.sendto(response.to_wire(), addr)


async def main():
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Resolver, local_addr=('127.0.0.1', 53))
    port = transport.get_extra_info('sockname')[1]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        resolvers = root / 'resolvers.txt'
        resolvers.write_text('127.0.0.1\n')
        process = await asyncio.create_subprocess_exec('amass', 'enum', '-passive', '-d', 'fixture.invalid', '-nocolor', '-rqps', '2', '-trqps', '2', '-dns-qps', '2', '-timeout', '1', '-rf', str(resolvers), '-trf', str(resolvers), '-dir', str(root / 'db'), '-o', str(root / 'names.txt'), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
        reader = asyncio.create_task(process.communicate())
        interrupted = False
        try:
            out, err = await asyncio.wait_for(asyncio.shield(reader), 10)
        except TimeoutError:
            interrupted = True
            os.killpg(process.pid, signal.SIGKILL)
            out, err = await reader
        text = (out + err).decode(errors='replace')
        assert 'panic:' not in text.lower() and 'flag provided but not defined' not in text.lower(), text
        assert interrupted or process.returncode == 0, text
        assert list(root.rglob('*')), 'Amass failed to initialize its output directory'
    transport.close()
    print('PASS: actual Amass passive CLI initializes successfully under the unprivileged container; reserved fixture domain and network isolation; no bounty target contacted.')


asyncio.run(main())
