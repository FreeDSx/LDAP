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

namespace Tests\Unit\FreeDSx\Ldap\Server\Metrics\Store;

use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;
use PHPUnit\Framework\TestCase;

final class SharedFileMetricsStoreTest extends TestCase
{
    private SharedFileMetricsStore $first;

    private SharedFileMetricsStore $second;

    private SharedFileMetricsStore $replacement;

    protected function setUp(): void
    {
        $files = SharedFile::openForEach(3);
        $this->first = new SharedFileMetricsStore(new SharedTexts($files));
        $this->second = new SharedFileMetricsStore(new SharedTexts($files));
        $this->replacement = new SharedFileMetricsStore(new SharedTexts($files));
        $this->first->claim(0);
        $this->second->claim(1);
    }

    public function test_the_values_of_every_process_add_up_except_for_the_times(): void
    {
        $this->first->set(
            MetricKey::STARTED_AT,
            100,
        );
        $this->first->set(
            MetricKey::RELOADED_AT,
            200,
        );
        $this->first->add(
            MetricKey::BYTES_SENT,
            5,
        );
        $this->first->publish();
        $this->second->set(
            MetricKey::STARTED_AT,
            101,
        );
        $this->second->set(
            MetricKey::RELOADED_AT,
            199,
        );
        $this->second->add(
            MetricKey::BYTES_SENT,
            7,
        );
        $this->second->publish();

        self::assertSame(
            [
                MetricKey::STARTED_AT => 100,
                MetricKey::RELOADED_AT => 200,
                MetricKey::BYTES_SENT => 12,
            ],
            $this->second->rows(),
        );
    }

    public function test_a_process_goes_on_from_what_the_one_before_it_published(): void
    {
        foreach ([2, 3] as $bytes) {
            $this->first->add(
                MetricKey::BYTES_SENT,
                $bytes,
            );
            $this->first->publish();
        }

        $this->replacement->claim(0);
        $this->replacement->add(
            MetricKey::BYTES_SENT,
            1,
        );
        $this->replacement->publish();

        self::assertSame(
            [MetricKey::BYTES_SENT => 6],
            $this->second->rows(),
        );
    }
}
