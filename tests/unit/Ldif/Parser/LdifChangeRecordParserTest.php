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

namespace Tests\Unit\FreeDSx\Ldap\Ldif\Parser;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\LdifParseException;
use FreeDSx\Ldap\Ldif\LdifChanges;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LdifChangeRecordParserTest extends TestCase
{
    public function test_it_parses_a_changetype_add_record_into_an_add_request(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: add\nobjectClass: top\nobjectClass: person\ncn: alice\nsn: A\n",
        );

        self::assertCount(
            1,
            $result,
        );
        $request = $result->requests()[0];
        self::assertInstanceOf(
            AddRequest::class,
            $request,
        );
        self::assertSame(
            'cn=alice,dc=x',
            $request->getEntry()->getDn()->toString(),
        );
        self::assertSame(
            ['A'],
            $request->getEntry()->get('sn')?->getValues(),
        );
    }

    public function test_it_parses_a_changetype_delete_record_into_a_delete_request(): void
    {
        $result = LdifChanges::fromString("dn: cn=bob,dc=x\nchangetype: delete\n");

        self::assertCount(
            1,
            $result,
        );
        $request = $result->requests()[0];
        self::assertInstanceOf(
            DeleteRequest::class,
            $request,
        );
        self::assertSame(
            'cn=bob,dc=x',
            $request->getDn()->toString(),
        );
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function keysFoldedAcrossLines(): iterable
    {
        yield 'dn' => [
            "d\n n: cn=x,dc=foo,dc=bar\nchangetype: delete\n",
            ['delete cn=x,dc=foo,dc=bar'],
        ];
        yield 'the dn of a second record' => [
            "dn: cn=a,dc=foo,dc=bar\nchangetype: delete\n\nd\n n: cn=b,dc=foo,dc=bar\nchangetype: delete\n",
            ['delete cn=a,dc=foo,dc=bar', 'delete cn=b,dc=foo,dc=bar'],
        ];
        yield 'changetype' => [
            "dn: cn=x,dc=foo,dc=bar\nchange\n type: delete\n",
            ['delete cn=x,dc=foo,dc=bar'],
        ];
        yield 'control' => [
            "dn: cn=x,dc=foo,dc=bar\ncont\n rol: 1.2.840.113556.1.4.805 true\nchangetype: delete\n",
            ['delete cn=x,dc=foo,dc=bar 1.2.840.113556.1.4.805'],
        ];
        yield 'a mod-spec operation' => [
            "dn: cn=x,dc=foo,dc=bar\nchangetype: modify\nad\n d: description\ndescription: a\n-\n",
            ['modify cn=x,dc=foo,dc=bar 1'],
        ];
        yield 'a mod-spec separator followed by an empty continuation' => [
            "dn: cn=x,dc=foo,dc=bar\nchangetype: modify\nadd: description\ndescription: a\n-\n \n"
            . "replace: sn\nsn: b\n-\n",
            ['modify cn=x,dc=foo,dc=bar 2'],
        ];
        yield 'version' => [
            "vers\n ion: 1\n\ndn: cn=x,dc=foo,dc=bar\nchangetype: delete\n",
            ['delete cn=x,dc=foo,dc=bar'],
        ];
    }

    /**
     * @param list<string> $expected
     */
    #[DataProvider('keysFoldedAcrossLines')]
    public function test_a_fold_inside_a_key_is_joined_before_the_key_is_read(
        string $ldif,
        array $expected,
    ): void {
        self::assertSame(
            $expected,
            self::summaryOf(LdifChanges::fromString($ldif)),
        );
    }

    public function test_a_folded_key_reports_an_error_at_the_first_line_of_its_logical_line(): void
    {
        $this->assertParseFails(
            "dn: cn=x,dc=foo,dc=bar\nchange\n type: frobnicate\n",
            'Unsupported changetype "frobnicate"',
            2,
            'change',
        );
    }

    public function test_it_rejects_content_after_a_delete_changetype(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('Unexpected directive after "changetype: delete"');

        LdifChanges::fromString("dn: cn=bob,dc=x\nchangetype: delete\ncn: trailing\n");
    }

    public function test_it_parses_a_modify_record_with_a_single_replace_modspec(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modify\nreplace: sn\nsn: Anderson\n-\n",
        );

        $request = $result->requests()[0];
        self::assertInstanceOf(
            ModifyRequest::class,
            $request,
        );
        self::assertSame(
            'cn=alice,dc=x',
            $request->getDn()->toString(),
        );
        self::assertCount(
            1,
            $request->getChanges(),
        );
        $change = $request->getChanges()[0];
        self::assertSame(
            Change::TYPE_REPLACE,
            $change->getType(),
        );
        self::assertSame(
            ['Anderson'],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_it_parses_a_modify_record_with_multiple_modspecs_terminated_by_dash(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modify\n"
            . "add: telephoneNumber\ntelephoneNumber: 555-0100\n-\n"
            . "delete: description\n-\n"
            . "replace: sn\nsn: Anderson\n-\n",
        );

        $request = $result->requests()[0];
        self::assertInstanceOf(
            ModifyRequest::class,
            $request,
        );
        $changes = $request->getChanges();
        self::assertCount(
            3,
            $changes,
        );
        self::assertSame(
            Change::TYPE_ADD,
            $changes[0]->getType(),
        );
        self::assertSame(
            'telephoneNumber',
            $changes[0]->getAttribute()->getName(),
        );
        self::assertSame(
            Change::TYPE_DELETE,
            $changes[1]->getType(),
        );
        self::assertSame(
            'description',
            $changes[1]->getAttribute()->getName(),
        );
        self::assertSame(
            [],
            $changes[1]->getAttribute()->getValues(),
        );
        self::assertSame(
            Change::TYPE_REPLACE,
            $changes[2]->getType(),
        );
    }

    public function test_it_parses_a_modify_modspec_deleting_a_specific_value(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modify\ndelete: telephoneNumber\ntelephoneNumber: 555-0100\n-\n",
        );

        $request = $result->requests()[0];
        self::assertInstanceOf(
            ModifyRequest::class,
            $request,
        );
        $change = $request->getChanges()[0];
        self::assertSame(
            Change::TYPE_DELETE,
            $change->getType(),
        );
        self::assertSame(
            ['555-0100'],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_it_rejects_a_modspec_without_a_dash_terminator(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('missing "-" terminator');

        LdifChanges::fromString("dn: cn=alice,dc=x\nchangetype: modify\nreplace: sn\nsn: Anderson\n");
    }

    public function test_it_rejects_a_modspec_value_with_a_mismatched_attribute(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('does not match values for');

        LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modify\nreplace: sn\ncn: not-sn\n-\n",
        );
    }

    public function test_it_rejects_an_unknown_modspec_op(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('Expected an add:, delete:, or replace:');

        LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modify\nbogus: sn\nsn: x\n-\n",
        );
    }

    public function test_it_parses_a_modrdn_record_without_newsuperior(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modrdn\nnewrdn: cn=alicia\ndeleteoldrdn: 1\n",
        );

        $request = $result->requests()[0];
        self::assertInstanceOf(
            ModifyDnRequest::class,
            $request,
        );
        self::assertSame(
            'cn=alice,dc=x',
            $request->getDn()->toString(),
        );
        self::assertSame(
            'cn=alicia',
            $request->getNewRdn()->toString(),
        );
        self::assertTrue($request->getDeleteOldRdn());
        self::assertNull($request->getNewParentDn());
    }

    public function test_it_parses_a_modrdn_record_with_newsuperior_and_deleteoldrdn_zero(): void
    {
        $result = LdifChanges::fromString(
            "dn: cn=alice,ou=old,dc=x\nchangetype: modrdn\nnewrdn: cn=alicia\ndeleteoldrdn: 0\nnewsuperior: ou=new,dc=x\n",
        );

        $request = $result->requests()[0];
        self::assertInstanceOf(
            ModifyDnRequest::class,
            $request,
        );
        self::assertFalse($request->getDeleteOldRdn());
        self::assertSame(
            'ou=new,dc=x',
            $request->getNewParentDn()?->toString(),
        );
    }

    public function test_it_decodes_a_base64_newrdn(): void
    {
        $ldif = "dn: cn=foo,dc=x\nchangetype: modrdn\nnewrdn:: " . base64_encode('cn=Bär') . "\ndeleteoldrdn: 1\n";

        $request = LdifChanges::fromString($ldif)->requests()[0];
        self::assertInstanceOf(
            ModifyDnRequest::class,
            $request,
        );
        self::assertSame(
            'cn=Bär',
            $request->getNewRdn()->toString(),
        );
    }

    public function test_it_rejects_a_modrdn_record_missing_newrdn_at_the_records_dn_line(): void
    {
        $this->assertParseFails(
            "dn: cn=alice,dc=x\nchangetype: modrdn\ndeleteoldrdn: 1\n",
            'Missing "newrdn:"',
            1,
            'dn: cn=alice,dc=x',
        );
    }

    public function test_it_rejects_a_modrdn_record_missing_deleteoldrdn_at_the_records_dn_line(): void
    {
        $this->assertParseFails(
            "dn: cn=alice,dc=x\nchangetype: modrdn\nnewrdn: cn=alicia\n",
            'Missing "deleteoldrdn:"',
            1,
            'dn: cn=alice,dc=x',
        );
    }

    public function test_it_rejects_deleteoldrdn_that_is_not_zero_or_one(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('must be 0 or 1');

        LdifChanges::fromString(
            "dn: cn=alice,dc=x\nchangetype: modrdn\nnewrdn: cn=alicia\ndeleteoldrdn: 2\n",
        );
    }

    public function test_it_rejects_an_unknown_changetype_at_its_own_line(): void
    {
        $this->assertParseFails(
            "dn: cn=alice,dc=x\nchangetype: bogus\n",
            'Unsupported changetype "bogus"',
            2,
            'changetype: bogus',
        );
    }

    public function test_it_reads_a_control_that_precedes_the_changetype(): void
    {
        $record = LdifChanges::fromString(
            "dn: ou=Product Development,dc=airius,dc=com\n"
            . "control: 1.2.840.113556.1.4.805 true\n"
            . "changetype: delete\n",
        )->toArray()[0];

        self::assertInstanceOf(
            DeleteRequest::class,
            $record->request,
        );
        self::assertCount(
            1,
            $record->controls,
        );
        self::assertSame(
            '1.2.840.113556.1.4.805',
            $record->controls[0]->getTypeOid(),
        );
        self::assertTrue($record->controls[0]->getCriticality());
    }

    public function test_a_control_defaults_to_not_critical_and_carries_no_value(): void
    {
        $record = LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4\nchangetype: delete\n",
        )->toArray()[0];

        self::assertFalse($record->controls[0]->getCriticality());
        self::assertNull($record->controls[0]->getValue());
    }

    /**
     * RFC 5234 2.3 makes the ABNF's quoted "true" and "false" case insensitive.
     */
    public function test_a_control_criticality_is_read_without_regard_to_case(): void
    {
        $record = LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4 TRUE\nchangetype: delete\n",
        )->toArray()[0];

        self::assertTrue($record->controls[0]->getCriticality());
    }

    public function test_it_reads_every_control_a_record_carries_in_order(): void
    {
        $record = LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4\ncontrol: 5.6.7.8 true\nchangetype: delete\n",
        )->toArray()[0];

        self::assertSame(
            ['1.2.3.4', '5.6.7.8'],
            array_map(
                static fn(Control $control): string => $control->getTypeOid(),
                $record->controls,
            ),
        );
    }

    public function test_it_reads_a_plain_control_value(): void
    {
        $record = LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4 true: hello\nchangetype: delete\n",
        )->toArray()[0];

        self::assertSame(
            'hello',
            $record->controls[0]->getValue(),
        );
    }

    public function test_it_decodes_a_base64_control_value(): void
    {
        $record = LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4 true:: aGVsbG8=\nchangetype: delete\n",
        )->toArray()[0];

        self::assertSame(
            'hello',
            $record->controls[0]->getValue(),
        );
    }

    public function test_it_rejects_a_control_criticality_that_is_not_a_boolean(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('must be "true" or "false"');

        LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: 1.2.3.4 maybe\nchangetype: delete\n",
        );
    }

    public function test_it_rejects_a_control_with_no_oid(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('needs a control OID');

        LdifChanges::fromString(
            "dn: cn=alice,dc=x\ncontrol: \nchangetype: delete\n",
        );
    }

    private function assertParseFails(
        string $ldif,
        string $message,
        int $line,
        string $sourceLine,
    ): void {
        try {
            LdifChanges::fromString($ldif);
            self::fail('Expected an LdifParseException.');
        } catch (LdifParseException $e) {
            self::assertStringContainsString(
                $message,
                $e->getMessage(),
            );
            self::assertSame(
                $line,
                $e->getLineNumber(),
            );
            self::assertSame(
                $sourceLine,
                $e->getSourceLine(),
            );
        }
    }

    /**
     * @return list<string>
     */
    private static function summaryOf(LdifChanges $changes): array
    {
        $summary = [];

        foreach ($changes as $record) {
            $request = $record->request;
            $line = match (true) {
                $request instanceof DeleteRequest => 'delete ' . $request->getDn()->toString(),
                $request instanceof ModifyRequest => 'modify ' . $request->getDn()->toString()
                    . ' ' . count($request->getChanges()),
                default => $request::class,
            };

            foreach ($record->controls as $control) {
                $line .= ' ' . $control->getTypeOid();
            }
            $summary[] = $line;
        }

        return $summary;
    }
}
