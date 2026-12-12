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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Replication;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;
use PHPUnit\Framework\TestCase;

final class ProviderConfigTest extends TestCase
{
    public function test_replication_requires_confidentiality_by_default(): void
    {
        self::assertTrue((new ProviderConfig())->isRequireConfidentiality());
    }

    public function test_the_confidentiality_requirement_can_be_lifted(): void
    {
        self::assertFalse((new ProviderConfig())->setRequireConfidentiality(false)->isRequireConfidentiality());
    }

    public function test_a_poll_interval_of_zero_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        (new ProviderConfig())->setPollInterval(0);
    }
}
