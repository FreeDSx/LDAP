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

use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\LinkedFilterTranslator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\ValidatedAttribute;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;

final class LinkedFilterTranslatorTest extends TestCase
{
    private LinkedFilterTranslator $subject;

    protected function setUp(): void
    {
        $this->subject = new LinkedFilterTranslator(new LinkedAttributes(SchemaResource::Core->load()));
    }

    public function test_returns_null_for_non_linked_and_option_bearing_attributes(): void
    {
        self::assertNull($this->subject->translatePresent(ValidatedAttribute::from('cn')));
        self::assertNull($this->subject->translatePresent(ValidatedAttribute::from('member;lang-en')));
        self::assertNull($this->subject->translateEquality(
            ValidatedAttribute::from('cn'),
            'Alice',
        ));
        self::assertNull($this->subject->translateEquality(
            ValidatedAttribute::from('member;lang-en'),
            'cn=alice,dc=example,dc=com',
        ));
    }

    public function test_translates_forward_and_backlink_presence_as_opaque(): void
    {
        $forward = $this->subject->translatePresent(ValidatedAttribute::from('member'));
        $backward = $this->subject->translatePresent(ValidatedAttribute::from('memberOf'));

        self::assertNotNull($forward);
        self::assertNull($forward->shape->rows);
        self::assertStringContainsString(
            'SELECT l.owner_entry_id',
            $forward->sql,
        );
        self::assertStringContainsString(
            'FROM entry_attribute_links l',
            $forward->sql,
        );
        self::assertNotNull($backward);
        self::assertNull($backward->shape->rows);
        self::assertStringContainsString(
            'SELECT l.target_entry_id',
            $backward->sql,
        );
        self::assertStringContainsString(
            'FROM entry_attribute_links l',
            $backward->sql,
        );
        self::assertStringContainsString(
            "l.attr_name_lower = 'member'",
            $backward->sql,
        );
    }

    public function test_translates_forward_backlink_and_uid_carrying_equality_with_counted_shape(): void
    {
        $forward = $this->subject->translateEquality(
            ValidatedAttribute::from('member'),
            'CN=Alice,DC=example,DC=com',
        );
        $backward = $this->subject->translateEquality(
            ValidatedAttribute::from('memberOf'),
            'CN=Admins,DC=example,DC=com',
        );
        $unique = $this->subject->translateEquality(
            ValidatedAttribute::from('uniqueMember'),
            "CN=Alice,DC=example,DC=com#'0101'B",
        );

        self::assertNotNull($forward);
        self::assertNotNull($forward->shape->rows);
        self::assertSame(
            ['cn=alice,dc=example,dc=com'],
            $forward->params,
        );
        self::assertNotNull($backward);
        self::assertStringContainsString(
            'JOIN entries o ON o.entry_id = l.owner_entry_id',
            $backward->sql,
        );
        self::assertSame(
            ['cn=admins,dc=example,dc=com'],
            $backward->params,
        );
        self::assertNotNull($unique);
        self::assertStringContainsString(
            't.lc_dn = ? AND l.target_uid = ?',
            $unique->sql,
        );
        self::assertSame(
            ['cn=alice,dc=example,dc=com', '#0101'],
            $unique->params,
        );
    }
}
