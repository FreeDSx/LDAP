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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization;

use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use PHPUnit\Framework\TestCase;

final class ConfigurationChecksTest extends TestCase
{
    public function test_merging_keeps_each_kind_of_check_with_these_checks_first(): void
    {
        [$requirement, $otherRequirement] = [
            $this->createStub(RequirementInterface::class),
            $this->createStub(RequirementInterface::class),
        ];
        [$advisory, $otherAdvisory, $servedAdvisory, $otherServedAdvisory] = [
            $this->createStub(AdvisoryInterface::class),
            $this->createStub(AdvisoryInterface::class),
            $this->createStub(AdvisoryInterface::class),
            $this->createStub(AdvisoryInterface::class),
        ];

        $merged = (new ConfigurationChecks(
            [$requirement],
            [$advisory],
            [$servedAdvisory],
        ))->merge(new ConfigurationChecks(
            [$otherRequirement],
            [$otherAdvisory],
            [$otherServedAdvisory],
        ));

        self::assertSame(
            [
                [$requirement, $otherRequirement],
                [$advisory, $otherAdvisory],
                [$servedAdvisory, $otherServedAdvisory],
            ],
            [
                $merged->requirements(),
                $merged->startupAdvisories(),
                $merged->servedAdvisories(),
            ],
        );
    }
}
