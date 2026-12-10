<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\NetworkConfig;

/**
 * How a test listener offers TLS with the test certificate.
 */
enum TlsMode: string
{
    case None = 'none';

    case Ldaps = 'ldaps';

    case StartTls = 'starttls';

    public const SSL_KEY = __DIR__ . '/../../../resources/cert/test-cases/server.key';

    public const SSL_CERT = __DIR__ . '/../../../resources/cert/test-cases/server.crt';

    public function applyTo(NetworkConfig $network): void
    {
        $network->setUseSsl($this === self::Ldaps);
        if ($this === self::None) {
            return;
        }

        $network
            ->setSslCert(self::SSL_CERT)
            ->setSslCertKey(self::SSL_KEY);
    }
}
