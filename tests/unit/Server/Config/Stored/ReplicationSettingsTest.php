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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReplicationSettingsTest extends TestCase
{
    public function test_replication_is_confidential_and_keeps_every_change_by_default(): void
    {
        $subject = new ReplicationSettings();

        self::assertSame(
            [
                true,
                1.0,
                5.0,
                null,
                null,
            ],
            [
                $subject->isRequireConfidentiality(),
                $subject->getPollInterval(),
                $subject->getForwardInterval(),
                $subject->getRetention()->maxRecords,
                $subject->getRetention()->maxAgeSeconds,
            ],
        );
    }

    #[DataProvider('intervalWithoutPauseProvider')]
    public function test_a_poll_interval_that_is_not_positive_is_refused(float $interval): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The sync poll interval must be greater than zero.');

        new ReplicationSettings(pollInterval: $interval);
    }

    #[DataProvider('intervalWithoutPauseProvider')]
    public function test_a_forward_interval_that_is_not_positive_is_refused(float $interval): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The forward interval must be greater than zero.');

        new ReplicationSettings(forwardInterval: $interval);
    }

    /**
     * @return iterable<string, array{float}>
     */
    public static function intervalWithoutPauseProvider(): iterable
    {
        yield 'zero' => [0.0];
        yield 'negative' => [-0.5];
    }
}
