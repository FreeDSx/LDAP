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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use Closure;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function sprintf;

final class SearchLimitsConfigTest extends TestCase
{
    private SearchLimitsConfig $subject;

    protected function setUp(): void
    {
        $this->subject = new SearchLimitsConfig();
    }

    public function test_it_caps_searches_by_default(): void
    {
        self::assertSame(
            [1000, 120, 1000, 5000, 0, 0, 25, null, true],
            [
                $this->subject->getMaxSearchSize(),
                $this->subject->getMaxSearchTimeLimit(),
                $this->subject->getMaxSearchPageSize(),
                $this->subject->getMaxSearchLookthrough(),
                $this->subject->getMaxSearchPagedLookthrough(),
                $this->subject->getMaxSearchVlvLookthrough(),
                $this->subject->getMaxPagingSessions(),
                $this->subject->getMaxLinkedValues(),
                $this->subject->getSearchLimitRules()->isEmpty(),
            ],
        );
    }

    public function test_it_can_set_each_cap(): void
    {
        $this->subject
            ->setMaxSearchSize(500)
            ->setMaxSearchTimeLimit(60)
            ->setMaxSearchPageSize(250)
            ->setMaxSearchLookthrough(4000)
            ->setMaxSearchPagedLookthrough(100000)
            ->setMaxSearchVlvLookthrough(20000)
            ->setMaxPagingSessions(5)
            ->setMaxLinkedValues(0);

        self::assertSame(
            [500, 60, 250, 4000, 100000, 20000, 5, 0],
            [
                $this->subject->getMaxSearchSize(),
                $this->subject->getMaxSearchTimeLimit(),
                $this->subject->getMaxSearchPageSize(),
                $this->subject->getMaxSearchLookthrough(),
                $this->subject->getMaxSearchPagedLookthrough(),
                $this->subject->getMaxSearchVlvLookthrough(),
                $this->subject->getMaxPagingSessions(),
                $this->subject->getMaxLinkedValues(),
            ],
        );
    }

    /**
     * @param Closure(SearchLimitsConfig): mixed $set
     */
    #[DataProvider('negativeCapProvider')]
    public function test_a_negative_cap_is_refused(
        Closure $set,
        string $limit,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(sprintf(
            'The search limit "%s" cannot be negative.',
            $limit,
        ));

        $set($this->subject);
    }

    /**
     * @return iterable<string, array{Closure(SearchLimitsConfig): mixed, string}>
     */
    public static function negativeCapProvider(): iterable
    {
        yield 'size' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchSize(-1),
            'maxSearchSize',
        ];
        yield 'time limit' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchTimeLimit(-1),
            'maxSearchTimeLimit',
        ];
        yield 'page size' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchPageSize(-1),
            'maxSearchPageSize',
        ];
        yield 'lookthrough' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchLookthrough(-1),
            'maxSearchLookthrough',
        ];
        yield 'paged lookthrough' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchPagedLookthrough(-1),
            'maxSearchPagedLookthrough',
        ];
        yield 'VLV lookthrough' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxSearchVlvLookthrough(-1),
            'maxSearchVlvLookthrough',
        ];
        yield 'paging sessions' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxPagingSessions(-1),
            'maxPagingSessions',
        ];
        yield 'linked values' => [
            // @phpstan-ignore argument.type
            static fn(SearchLimitsConfig $config): mixed => $config->setMaxLinkedValues(-1),
            'maxLinkedValues',
        ];
        yield 'on construction' => [
            // @phpstan-ignore argument.type
            static fn(): mixed => new SearchLimitsConfig(maxSearchLookthrough: -1),
            'maxSearchLookthrough',
        ];
    }

    public function test_it_can_set_the_per_identity_rules(): void
    {
        $rules = (new SearchLimitRules())->withRules(SearchLimitRule::for(
            Subject::anonymous(),
            new SearchLimits(maxSearchSize: 10),
        ));

        $this->subject->setSearchLimitRules($rules);

        self::assertSame(
            $rules,
            $this->subject->getSearchLimitRules(),
        );
    }

    public function test_the_search_limits_carry_its_caps(): void
    {
        $subject = new SearchLimitsConfig(
            maxSearchSize: 500,
            maxSearchTimeLimit: 60,
            maxSearchPageSize: 250,
            maxSearchLookthrough: 4000,
            maxSearchPagedLookthrough: 100000,
            maxSearchVlvLookthrough: 20000,
            maxPagingSessions: 5,
            maxLinkedValues: 3000,
        );

        self::assertEquals(
            new SearchLimits(
                maxSearchSize: 500,
                maxSearchTimeLimit: 60,
                maxSearchPageSize: 250,
                maxSearchLookthrough: 4000,
                maxSearchPagedLookthrough: 100000,
                maxPagingSessions: 5,
                maxLinkedValues: 3000,
                maxSearchVlvLookthrough: 20000,
            ),
            $subject->toSearchLimits(),
        );
    }
}
