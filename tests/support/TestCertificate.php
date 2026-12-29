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
     * The certificate of the CA that issued the trusted ones.
     */
    public const CA = self::DIRECTORY . 'ext-ca.crt';

    private const DIRECTORY = __DIR__ . '/../resources/cert/test-cases/';

    public function path(): string
    {
        return self::DIRECTORY . $this->value . '.crt';
    }

    public function applyTo(ClientOptions $options): ClientOptions
    {
        return $options
            ->setSslCert($this->path())
            ->setSslCertKey(self::DIRECTORY . $this->value . '.key');
    }
}
