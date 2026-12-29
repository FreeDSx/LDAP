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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Rule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjects;
use PHPUnit\Framework\TestCase;

final class RuleSubjectsTest extends TestCase
{
    public function test_a_rule_for_no_one_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        RuleSubjects::assertUsable([]);
    }

    public function test_groups_listing_members_in_different_attributes_cannot_share_a_rule(): void
    {
        $this->expectException(InvalidArgumentException::class);

        RuleSubjects::assertUsable([
            RuleSubject::group('cn=staff,dc=foo,dc=bar'),
            RuleSubject::group(
                'cn=others,dc=foo,dc=bar',
                'uniqueMember',
            ),
        ]);
    }

    public function test_groups_listing_members_in_the_same_attribute_can_share_a_rule_with_others(): void
    {
        $this->expectNotToPerformAssertions();

        RuleSubjects::assertUsable([
            RuleSubject::authenticated(),
            RuleSubject::group(
                'cn=staff,dc=foo,dc=bar',
                'uniqueMember',
            ),
            RuleSubject::group(
                'cn=others,dc=foo,dc=bar',
                'UNIQUEMEMBER',
            ),
        ]);
    }
}
