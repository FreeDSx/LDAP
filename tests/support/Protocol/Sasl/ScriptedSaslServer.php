<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Support\FreeDSx\Ldap\Protocol\Sasl;

use FreeDSx\Asn1\Exception\PartialPduException;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;

/**
 * A server that answers nothing but SASL binds, one connection at a time.
 */
final class ScriptedSaslServer
{
    public function __construct(
        private readonly SocketServerInterface $server,
        private readonly ScriptedServerProof $proof,
        private readonly string $password,
        private readonly LdapEncoder $encoder,
        private readonly RequestMessageDecoder $decoder,
    ) {}

    public function run(): void
    {
        while (($socket = $this->server->accept()) !== null) {
            $this->serve($socket);
            $socket->close();
        }
    }

    private function serve(SocketInterface $socket): void
    {
        $exchange = null;

        while (($message = $this->receive($socket)) !== null) {
            $request = $message->getRequest();
            if (!$request instanceof SaslBindRequest) {
                return;
            }
            $exchange ??= new ScriptedSaslExchange(
                MechanismName::from($request->getMechanism()),
                $this->proof,
                $this->password,
            );
            $response = new LdapMessageResponse(
                $message->getMessageId(),
                $exchange->answer($request->getCredentials()),
            );
            $socket->write($this->encoder->encode($response->toAsn1()));
        }
    }

    private function receive(SocketInterface $socket): ?LdapMessageRequest
    {
        $received = '';

        while (($data = $socket->read()) !== false && $data !== '') {
            $received .= $data;

            try {
                return $this->decoder->decode($this->encoder->decode($received));
            } catch (PartialPduException) {
                continue;
            }
        }

        return null;
    }
}
