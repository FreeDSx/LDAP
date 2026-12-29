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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;

use function file_get_contents;
use function is_file;
use function openssl_x509_read;
use function realpath;

/**
 * Verifying client certificates needs a CA file with a certificate in it, or every TLS client is refused.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ClientCertificatesRequirement implements RequirementInterface
{
    public function __construct(private NetworkConfig $network) {}

    public function assertMet(): void
    {
        if (!$this->network->getClientCertificates()->areVerified()) {
            return;
        }

        if ($this->holdsCertificate((string) $this->network->getSslCaCert())) {
            return;
        }

        throw new RuntimeException(
            'Client certificates cannot be verified. Set sslCaCert to a readable file with the CA certificates to trust.',
        );
    }

    private function holdsCertificate(string $path): bool
    {
        // Resolved first, since OpenSSL cannot read from a stream wrapper.
        $file = (string) realpath($path);
        $bundle = is_file($file)
            ? @file_get_contents($file)
            : false;

        return $bundle !== false
            && @openssl_x509_read($bundle) !== false;
    }
}
