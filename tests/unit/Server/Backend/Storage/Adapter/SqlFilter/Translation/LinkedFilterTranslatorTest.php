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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\NoStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\StatementPauseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\AttributeTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\LinkedFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\ValidatedAttribute;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class LinkedFilterTranslatorTest extends TestCase
{
    private LinkedFilterTranslator $subject;

    protected function setUp(): void
    {
        $this->subject = $this->subjectWith(new NoStatementPause());
    }

    public function test_a_pause_comes_first_in_the_set_of_links_alone(): void
    {
        $filters = $this->subjectWith(new SqliteStatementPause(new RecordingSleeper()))
            ->translatePresent(new AttributeTargets(
                ValidatedAttribute::from('member'),
                ['member'],
                [],
                ['member'],
                [],
            ));

        self::assertStringContainsString(
            "WHERE freedsx_pause() AND l.attr_name_lower = 'member'",
            $filters[0]->sql,
        );
        self::assertStringNotContainsString(
            'freedsx_pause',
            $filters[0]->correlatedSql ?? '',
        );
    }

    public function test_returns_empty_arms_when_targets_have_no_linked_attributes(): void
    {
        $sidecarOnly = new AttributeTargets(
            ValidatedAttribute::from('cn'),
            ['cn'],
            ['cn'],
            [],
            [],
        );

        self::assertSame(
            [],
            $this->subject->translatePresent($sidecarOnly),
        );
        self::assertSame(
            [],
            $this->subject->translateEquality(
                $sidecarOnly,
                'Alice',
            ),
        );
    }

    public function test_translates_forward_and_backlink_presence_as_opaque(): void
    {
        $forward = $this->subject->translatePresent(new AttributeTargets(
            ValidatedAttribute::from('member'),
            ['member'],
            [],
            ['member'],
            [],
        ));
        $backward = $this->subject->translatePresent(new AttributeTargets(
            ValidatedAttribute::from('memberOf'),
            ['memberof'],
            [],
            [],
            ['member'],
        ));

        self::assertCount(
            1,
            $forward,
        );
        self::assertNull($forward[0]->shape->rows);
        self::assertStringContainsString(
            'SELECT l.owner_entry_id',
            $forward[0]->sql,
        );
        self::assertStringContainsString(
            'FROM entry_attribute_links l',
            $forward[0]->sql,
        );
        self::assertCount(
            1,
            $backward,
        );
        self::assertNull($backward[0]->shape->rows);
        self::assertStringContainsString(
            'SELECT l.target_entry_id',
            $backward[0]->sql,
        );
        self::assertStringContainsString(
            'FROM entry_attribute_links l',
            $backward[0]->sql,
        );
        self::assertStringContainsString(
            "l.attr_name_lower = 'member'",
            $backward[0]->sql,
        );
    }

    public function test_translates_forward_backlink_and_uid_carrying_equality_with_counted_shape(): void
    {
        $forward = $this->subject->translateEquality(
            new AttributeTargets(
                ValidatedAttribute::from('member'),
                ['member'],
                [],
                ['member'],
                [],
            ),
            'CN=Alice,DC=example,DC=com',
        );
        $backward = $this->subject->translateEquality(
            new AttributeTargets(
                ValidatedAttribute::from('memberOf'),
                ['memberof'],
                [],
                [],
                ['member'],
            ),
            'CN=Admins,DC=example,DC=com',
        );
        $unique = $this->subject->translateEquality(
            new AttributeTargets(
                ValidatedAttribute::from('uniqueMember'),
                ['uniquemember'],
                [],
                ['uniquemember'],
                [],
            ),
            "CN=Alice,DC=example,DC=com#'0101'B",
        );

        self::assertNotNull($forward);
        self::assertCount(
            1,
            $forward,
        );
        self::assertNotNull($forward[0]->shape->rows);
        self::assertSame(
            ['cn=alice,dc=example,dc=com'],
            $forward[0]->params,
        );
        self::assertNotNull($backward);
        self::assertCount(
            1,
            $backward,
        );
        self::assertStringContainsString(
            'JOIN entries o ON o.entry_id = l.owner_entry_id',
            $backward[0]->sql,
        );
        self::assertSame(
            ['cn=admins,dc=example,dc=com'],
            $backward[0]->params,
        );
        self::assertNotNull($unique);
        self::assertCount(
            1,
            $unique,
        );
        self::assertStringContainsString(
            't.lc_dn = ? AND l.target_uid = ?',
            $unique[0]->sql,
        );
        self::assertSame(
            ['cn=alice,dc=example,dc=com', '#0101'],
            $unique[0]->params,
        );
    }

    public function test_translates_multiple_forward_linked_attributes_with_in_predicate(): void
    {
        $arms = $this->subject->translateEquality(
            new AttributeTargets(
                ValidatedAttribute::from('distinguishedName'),
                ['distinguishedname', 'member', 'owner'],
                ['distinguishedname', 'member', 'owner'],
                ['member', 'owner'],
                [],
            ),
            'CN=Alice,DC=example,DC=com',
        );

        self::assertNotNull($arms);
        self::assertCount(
            1,
            $arms,
        );
        self::assertStringContainsString(
            "l.attr_name_lower IN ('member', 'owner')",
            $arms[0]->sql,
        );
    }

    private function subjectWith(StatementPauseInterface $pause): LinkedFilterTranslator
    {
        $schema = SchemaResource::Core->load();

        return new LinkedFilterTranslator(
            new LinkedAttributes($schema),
            new AttributeIndexForms(
                $schema,
                new EqualityComparatorResolver($schema),
            ),
            $pause,
        );
    }
}
