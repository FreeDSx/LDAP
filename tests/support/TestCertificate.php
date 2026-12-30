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

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Socket\Tls\Certificate;
use RuntimeException;

use function file_get_contents;
use function implode;
use function openssl_x509_fingerprint;
use function openssl_x509_read;
use function str_split;
use function strtoupper;

/**
 * The certificates a test client can present to a test server.
 */
enum TestCertificate: string
{
    /**
     * Its subject "/DC=bar/DC=foo/CN=extuser" maps to the seeded cn=extuser,dc=foo,dc=bar.
     */
    case User = 'ext-client';

    /**
     * Its subject maps to an entry that is not seeded.
     */
    case Nobody = 'ext-nobody';

    /**
     * Has the subject of the seeded user, though no CA the server trusts issued it.
     */
    case SelfSigned = 'ext-self-signed';

    /**
     * Holds one of each kind of name for "alice", with a subject that no entry is seeded for.
     */
    case Named = 'ext-named';

    /**
     * Holds the single address "mallory@example.com, email:alice@example.com".
     */
    case Forged = 'ext-forged';

    /**
     * Holds a user principal name in an encoding the server does not read.
     */
    case Unreadable = 'ext-unreadable';

    /**
     * The certificate of the CA that issued the trusted ones.
     */
    public const CA = self::DIRECTORY . 'ext-ca.crt';

    private const DIRECTORY = __DIR__ . '/../resources/cert/test-cases/';

    public function path(): string
    {
        return self::DIRECTORY . $this->value . '.crt';
    }

    public function certificate(): Certificate
    {
        $read = openssl_x509_read($this->pem());
        $certificate = $read === false
            ? null
            : Certificate::fromX509($read);

        return $certificate ?? throw new RuntimeException('The test certificate could not be read.');
    }

    /**
     * The fingerprint an entry holds to be logged in to with this certificate.
     */
    public function fingerprint(): string
    {
        return implode(
            ':',
            str_split(
                strtoupper((string) openssl_x509_fingerprint(
                    $this->pem(),
                    'sha256',
                )),
                2,
            ),
        );
    }

    public function applyTo(ClientOptions $options): ClientOptions
    {
        return $options
            ->setSslCert($this->path())
            ->setSslCertKey(self::DIRECTORY . $this->value . '.key');
    }

    private function pem(): string
    {
        return (string) file_get_contents($this->path());
    }
}
