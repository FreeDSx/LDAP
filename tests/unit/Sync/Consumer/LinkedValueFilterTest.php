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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Sync\Consumer\LinkedValueFilter;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class LinkedValueFilterTest extends TestCase
{
    private const GROUP_DN = 'cn=team,dc=example,dc=com';

    private const BOB = 'cn=bob,dc=example,dc=com';

    private RecordingLogger $logger;

    private LinkedValueFilter $subject;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
        $schema = SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load());
        $linked = new LinkedAttributes($schema);
        $this->subject = new LinkedValueFilter(
            $linked,
            new ServerOwnedLinkTargets(
                NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
                $linked,
                new AttributeTypeSpelling($schema),
            ),
            $this->logger,
        );
    }

    public function test_a_replicated_value_naming_a_server_owned_entry_is_left_out_and_logged(): void
    {
        $stored = $this->subject->storable($this->group(
            self::BOB,
            'commonName=manager,cn=config',
        ));

        self::assertSame(
            [
                [self::BOB],
                [
                    [
                        'level' => LogLevel::WARNING,
                        'message' => 'A replicated value names an entry in a server-owned naming context '
                            . 'and was left out.',
                        'context' => [
                            'dn' => self::GROUP_DN,
                            'attribute' => 'uniqueMember',
                        ],
                    ],
                ],
            ],
            [
                $stored->get('uniqueMember')?->getValues(),
                $this->logger->records,
            ],
        );
    }

    public function test_a_replicated_assignment_of_a_shared_policy_is_kept(): void
    {
        $entry = $this->group(self::BOB);
        $entry->add(new Attribute(
            'freeDSxPasswordPolicy',
            'cn=staff,' . ConfigDn::PasswordPolicies->value,
        ));

        self::assertSame(
            [
                $entry,
                [],
            ],
            [
                $this->subject->storable($entry),
                $this->logger->records,
            ],
        );
    }

    public function test_a_tagged_assignment_of_a_shared_policy_is_left_out_and_logged(): void
    {
        $entry = $this->group(self::BOB);
        $entry->add(new Attribute(
            'freeDSxPasswordPolicy;x-tag',
            'cn=staff,' . ConfigDn::PasswordPolicies->value,
        ));

        $stored = $this->subject->storable($entry);

        self::assertSame(
            [
                false,
                ['A replicated value names an entry in a server-owned naming context and was left out.'],
            ],
            [
                $stored->has('freeDSxPasswordPolicy;x-tag'),
                array_column(
                    $this->logger->records,
                    'message',
                ),
            ],
        );
    }

    public function test_a_value_left_out_of_a_tagged_description_leaves_the_untagged_one_alone(): void
    {
        $entry = $this->group(self::BOB);
        $entry->add(new Attribute(
            'uniqueMember;lang-en',
            'commonName=manager,cn=config',
            self::BOB,
        ));

        $stored = $this->subject->storable($entry);

        self::assertSame(
            [
                [self::BOB],
                [self::BOB],
            ],
            [
                $stored->get(
                    'uniqueMember',
                    true,
                )?->getValues(),
                $stored->get(
                    'uniqueMember;lang-en',
                    true,
                )?->getValues(),
            ],
        );
    }

    public function test_values_left_out_for_both_reasons_log_one_warning_each(): void
    {
        $stored = $this->subject->storable($this->group(
            self::aliceWithUidOf(LinkTarget::MAX_UID_BITS + 1),
            ConfigDn::Manager->value,
            self::BOB,
        ));

        self::assertSame(
            [
                [self::BOB],
                [
                    'A replicated value carries a uid longer than can be stored and was left out.',
                    'A replicated value names an entry in a server-owned naming context and was left out.',
                ],
            ],
            [
                $stored->get('uniqueMember')?->getValues(),
                array_column(
                    $this->logger->records,
                    'message',
                ),
            ],
        );
    }

    public function test_an_entry_with_nothing_to_leave_out_is_returned_as_given(): void
    {
        $entry = $this->group(
            self::aliceWithUidOf(LinkTarget::MAX_UID_BITS),
            self::BOB,
        );

        self::assertSame(
            $entry,
            $this->subject->storable($entry),
        );
        self::assertSame(
            [],
            $this->logger->records,
        );
    }

    public function test_a_uid_longer_than_can_be_stored_is_left_out(): void
    {
        $filtered = $this->subject->storable($this->group(
            self::aliceWithUidOf(LinkTarget::MAX_UID_BITS + 1),
            self::BOB,
        ));

        self::assertSame(
            [self::BOB],
            $filtered->get('uniqueMember')?->getValues(),
        );
    }

    public function test_the_entry_given_keeps_the_value_left_out(): void
    {
        $entry = $this->group(
            self::aliceWithUidOf(LinkTarget::MAX_UID_BITS + 1),
            self::BOB,
        );

        $this->subject->storable($entry);

        self::assertCount(
            2,
            $entry->get('uniqueMember')?->getValues() ?? [],
        );
    }

    public function test_an_attribute_left_with_no_value_is_removed(): void
    {
        $filtered = $this->subject->storable($this->group(self::aliceWithUidOf(LinkTarget::MAX_UID_BITS + 1)));

        self::assertFalse($filtered->has('uniqueMember'));
    }

    public function test_leaving_a_value_out_logs_a_warning_naming_the_entry_and_attribute(): void
    {
        $this->subject->storable($this->group(
            self::aliceWithUidOf(LinkTarget::MAX_UID_BITS + 1),
            self::BOB,
        ));

        self::assertSame(
            [
                [
                    'level' => LogLevel::WARNING,
                    'message' => 'A replicated value carries a uid longer than can be stored and was left out.',
                    'context' => [
                        'dn' => self::GROUP_DN,
                        'attribute' => 'uniqueMember',
                    ],
                ],
            ],
            $this->logger->records,
        );
    }

    private function group(string ...$uniqueMembers): Entry
    {
        return new Entry(
            self::GROUP_DN,
            new Attribute(
                'cn',
                'team',
            ),
            new Attribute(
                'uniqueMember',
                ...$uniqueMembers,
            ),
        );
    }

    private static function aliceWithUidOf(int $bits): string
    {
        return "cn=alice,dc=example,dc=com#'" . str_repeat(
            '1',
            $bits,
        ) . "'B";
    }
}
