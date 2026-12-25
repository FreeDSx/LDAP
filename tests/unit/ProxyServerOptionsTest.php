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

namespace Tests\Unit\FreeDSx\Ldap;

use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use PHPUnit\Framework\TestCase;

final class ProxyServerOptionsTest extends TestCase
{
    private ProxyServerOptions $subject;

    protected function setUp(): void
    {
        $this->subject = new ProxyServerOptions();
    }

    public function test_only_authenticated_clients_are_served_by_default(): void
    {
        self::assertSame(
            [true, false, ConfidentialityRequirement::None],
            self::authenticationOf($this->subject),
        );
    }

    public function test_the_authentication_asked_of_clients_can_be_set(): void
    {
        $this->subject
            ->setRequireAuthentication(false)
            ->setAllowAnonymous(true)
            ->setRequireConfidentiality(ConfidentialityRequirement::CredentialBind);

        self::assertSame(
            [false, true, ConfidentialityRequirement::CredentialBind],
            self::authenticationOf($this->subject),
        );
    }

    /**
     * @return array{bool, bool, ConfidentialityRequirement}
     */
    private static function authenticationOf(ProxyServerOptions $options): array
    {
        return [
            $options->isRequireAuthentication(),
            $options->isAllowAnonymous(),
            $options->getRequireConfidentiality(),
        ];
    }
}
