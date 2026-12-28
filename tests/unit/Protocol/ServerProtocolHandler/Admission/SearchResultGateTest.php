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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SearchResultGateTest extends TestCase
{
    use ServerContainerTrait;

    private const STAFF = 'cn=staff,dc=foo,dc=bar';

    private FilterEvaluatorInterface&MockObject $mockEvaluator;

    private BindToken $token;

    protected function setUp(): void
    {
        $this->mockEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $this->token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->fromContainer(InMemoryStorage::class)->store(EntryFixture::withUuid(new Entry(
            new Dn(self::STAFF),
            new Attribute(
                'member',
                'cn=a,dc=foo,dc=bar',
                'cn=b,dc=foo,dc=bar',
            ),
        )));
    }

    public function test_an_entry_returned_whole_is_the_entry_itself(): void
    {
        $entry = $this->person('cn=a,dc=foo,dc=bar');

        self::assertSame(
            $entry,
            $this->gate($this->allowing())->admit($entry),
        );
    }

    public function test_an_entry_the_identity_may_not_see_is_not_returned(): void
    {
        $gate = $this->gate(new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(
                Subject::anyone(),
                Target::subtree('ou=shown,dc=foo,dc=bar'),
            )],
        )));

        self::assertNull($gate->admit($this->person('cn=a,ou=hidden,dc=foo,dc=bar')));
        self::assertNotNull($gate->admit($this->person('cn=a,ou=shown,dc=foo,dc=bar')));
    }

    public function test_a_withheld_attribute_the_filter_does_not_read_is_left_out_without_judging_the_entry_again(): void
    {
        $this->mockEvaluator
            ->expects(self::never())
            ->method('evaluate');

        $returned = $this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'userPassword',
        )->forRead()))->admit($this->person('cn=a,dc=foo,dc=bar'));

        self::assertSame(
            ['cn', 'mail'],
            $this->descriptions($returned),
        );
    }

    public function test_decisions_stay_right_for_descriptions_past_those_remembered(): void
    {
        $fillers = array_map(
            static fn(int $i): string => "x-filler-{$i}",
            range(
                1,
                1100,
            ),
        );
        $entry = new Entry(
            new Dn('cn=a,dc=foo,dc=bar'),
            ...array_map(
                static fn(string $name): Attribute => new Attribute(
                    $name,
                    'value',
                ),
                $fillers,
            ),
            ...$this->person('cn=a,dc=foo,dc=bar')->getAttributes(),
        );
        $gate = $this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'userPassword',
        )->forRead()));

        $gate->admit($entry);

        self::assertSame(
            [...$fillers, 'cn', 'mail'],
            $this->descriptions($gate->admit($entry)),
        );
    }

    public function test_an_entry_that_stops_matching_once_stripped_is_not_returned(): void
    {
        $this->mockEvaluator
            ->expects(self::once())
            ->method('evaluate')
            ->willReturn(false);

        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                'userPassword',
            )->forRead()),
            filter: Filters::present('userPassword'),
        );

        self::assertNull($gate->admit($this->person('cn=a,dc=foo,dc=bar')));
    }

    public function test_an_entry_that_still_matches_once_stripped_is_returned_without_what_was_withheld(): void
    {
        $this->mockEvaluator
            ->expects(self::once())
            ->method('evaluate')
            ->with(self::callback(static fn(Entry $stripped): bool => $stripped->get('userPassword') === null))
            ->willReturn(true);

        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                'userPassword',
            )->forRead()),
            filter: Filters::or(
                Filters::present('userPassword'),
                Filters::present('cn'),
            ),
        );

        self::assertSame(
            ['cn', 'mail'],
            $this->descriptions($gate->admit($this->person('cn=a,dc=foo,dc=bar'))),
        );
    }

    public function test_a_backlink_the_entry_does_not_carry_is_still_judged_by_the_rules(): void
    {
        $judged = null;
        $this->mockEvaluator
            ->expects(self::once())
            ->method('evaluate')
            ->willReturnCallback(static function (Entry $entry) use (&$judged): bool {
                $judged = $entry;

                return false;
            });

        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                'memberOf',
            )->forRead()),
            filter: Filters::equal(
                'memberOf',
                self::STAFF,
            ),
        );

        self::assertNull($gate->admit($this->person('cn=a,dc=foo,dc=bar')));
        self::assertInstanceOf(
            Entry::class,
            $judged,
        );
        self::assertFalse($judged->has('memberOf'));
    }

    public function test_a_backlink_unreadable_on_one_entry_judges_only_that_entry_again(): void
    {
        $this->mockEvaluator
            ->expects(self::once())
            ->method('evaluate')
            ->willReturn(false);

        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::dn('cn=a,dc=foo,dc=bar'),
                'memberOf',
            )->forRead()),
            filter: Filters::equal(
                'memberOf',
                self::STAFF,
            ),
        );

        self::assertNull($gate->admit($this->person('cn=a,dc=foo,dc=bar')));
        self::assertNotNull($gate->admit($this->person('cn=b,dc=foo,dc=bar')));
    }

    public function test_withholding_what_the_filter_does_not_read_keeps_an_entry_matched_on_a_backlink(): void
    {
        $this->mockEvaluator
            ->expects(self::never())
            ->method('evaluate');

        $returned = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                'userPassword',
            )->forRead()),
            filter: Filters::equal(
                'memberOf',
                self::STAFF,
            ),
        )->admit($this->person('cn=a,dc=foo,dc=bar'));

        self::assertSame(
            ['cn', 'mail'],
            $this->descriptions($returned),
        );
    }

    public function test_an_attribute_neither_returned_nor_read_by_the_filter_is_never_put_to_the_rules(): void
    {
        $consulted = 0;
        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::callback(static function () use (&$consulted): bool {
                    $consulted++;

                    return false;
                }),
                Target::any(),
                'mail',
            )->forRead()),
            selected: [new Attribute('cn')],
        );

        $gate->admit($this->person('cn=a,dc=foo,dc=bar'));
        $gate->admit($this->person('cn=b,dc=foo,dc=bar'));

        self::assertSame(
            0,
            $consulted,
        );
    }

    public function test_a_decision_only_the_entry_can_make_is_made_for_each_entry(): void
    {
        $gate = $this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::subtree('ou=hidden,dc=foo,dc=bar'),
            'mail',
        )->forRead()));

        self::assertSame(
            ['cn', 'mail', 'userPassword'],
            $this->descriptions($gate->admit($this->person('cn=a,ou=shown,dc=foo,dc=bar'))),
        );
        self::assertSame(
            ['cn', 'userPassword'],
            $this->descriptions($gate->admit($this->person('cn=a,ou=hidden,dc=foo,dc=bar'))),
        );
    }

    public function test_an_attribute_is_readable_only_where_the_identity_may_read_it(): void
    {
        $gate = $this->gate($this->allowing(
            AttributeRule::deny(
                Subject::anyone(),
                Target::subtree('ou=hidden,dc=foo,dc=bar'),
                'mail',
            )->forRead(),
            AttributeRule::deny(
                Subject::anyone(),
                Target::any(),
                'userPassword',
            )->forRead(),
        ));
        $shown = $this->person('cn=a,ou=shown,dc=foo,dc=bar');

        self::assertSame(
            [true, false, false],
            [
                $gate->mayRead(
                    $shown,
                    'MAIL',
                ),
                $gate->mayRead(
                    $this->person('cn=a,ou=hidden,dc=foo,dc=bar'),
                    'mail',
                ),
                $gate->mayRead(
                    $shown,
                    'userPassword',
                ),
            ],
        );
    }

    public function test_a_reload_decides_what_the_identity_may_read_on_the_entries_still_to_come(): void
    {
        $accessControl = new ReloadableAccessControl($this->allowing());
        $gate = $this->gate($accessControl);
        $before = $this->person('cn=a,dc=foo,dc=bar');
        $after = $this->person('cn=b,dc=foo,dc=bar');

        $gate->admit($before);
        $readableBefore = $gate->mayRead(
            $before,
            'mail',
        );
        $accessControl->replace($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'mail',
        )->forRead()));
        $gate->admit($after);

        self::assertSame(
            [true, false],
            [
                $readableBefore,
                $gate->mayRead(
                    $after,
                    'mail',
                ),
            ],
        );
    }

    public function test_an_option_bearing_form_is_decided_by_its_type(): void
    {
        $returned = $this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'mail',
        )->forRead()))->admit(new Entry(
            new Dn('cn=a,dc=foo,dc=bar'),
            new Attribute(
                'cn',
                'a',
            ),
            new Attribute(
                'Mail;lang-en',
                'a@foo.bar',
            ),
        ));

        self::assertSame(
            ['cn'],
            $this->descriptions($returned),
        );
    }

    public function test_a_types_only_request_returns_descriptions_without_values(): void
    {
        $returned = $this->gate(
            $this->allowing(),
            typesOnly: true,
        )->admit($this->person('cn=a,dc=foo,dc=bar'));

        self::assertNotNull($returned);

        foreach ($returned->getAttributes() as $attribute) {
            self::assertSame(
                [],
                $attribute->getValues(),
            );
        }
    }

    public function test_a_request_for_no_attributes_returns_only_the_dn(): void
    {
        $gate = $this->gate(
            $this->allowing(),
            selected: [new Attribute('1.1')],
        );
        $returned = $gate->admit($this->person('cn=a,dc=foo,dc=bar'));

        self::assertTrue($gate->readsDNsOnly());
        self::assertSame(
            [],
            $this->descriptions($returned),
        );
        self::assertSame(
            'cn=a,dc=foo,dc=bar',
            $returned?->getDn()->toString(),
        );
    }

    public function test_a_named_attribute_alongside_the_no_attributes_selector_still_needs_values(): void
    {
        $gate = $this->gate(
            $this->allowing(),
            selected: [new Attribute('1.1'), new Attribute('mail')],
        );

        self::assertFalse($gate->readsDNsOnly());
    }

    public function test_a_dn_only_request_keeps_filter_values_when_some_entries_withhold_them(): void
    {
        $gate = $this->gate(
            $this->allowing(AttributeRule::deny(
                Subject::anyone(),
                Target::dn('cn=a,dc=foo,dc=bar'),
                'cn',
            )->forRead()),
            selected: [new Attribute('1.1')],
        );

        self::assertFalse($gate->readsDNsOnly());
    }

    public function test_a_dn_only_request_keeps_a_confidential_type_readable_through_a_group(): void
    {
        TestServerOptions::addRules(
            $this->serverOptions(),
            AccessRule::allow(
                'readable passwords',
                10,
                [AccessRight::Read],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::everyEntry())
                ->forAttributes('userPassword'),
            AccessRule::allow(
                'confidential passwords for the staff',
                10,
                [AccessRight::ReadConfidential],
            )
                ->to(AccessSubject::group(self::STAFF))
                ->forAttributes('userPassword'),
        );
        $gate = $this->fromContainer(
            SearchResultGateFactory::class,
            [InMemoryStorage::class => $this->fromContainer(InMemoryStorage::class)],
        )->forRequest(
            new SearchRequest(
                Filters::present('userPassword'),
                SearchRequest::ATTRIBUTES_NONE,
            ),
            BindToken::fromDn('cn=a,dc=foo,dc=bar'),
        );

        self::assertTrue($gate->admitsEveryMatch());
        self::assertFalse($gate->readsDNsOnly());
    }

    public function test_a_search_read_without_values_ends_once_a_changed_policy_needs_them(): void
    {
        $accessControl = new ReloadableAccessControl($this->allowing());
        $gate = $this->gate(
            $accessControl,
            selected: [new Attribute('1.1')],
        );
        $gate->readsDNsOnly();
        $accessControl->replace($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'cn',
        )->forRead()));

        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $gate->admit(new Entry('cn=a,dc=foo,dc=bar'));
    }

    public function test_a_search_read_without_values_continues_under_a_changed_policy_that_needs_none(): void
    {
        $accessControl = new ReloadableAccessControl($this->allowing());
        $gate = $this->gate(
            $accessControl,
            selected: [new Attribute('1.1')],
        );
        $gate->readsDNsOnly();
        $accessControl->replace($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'mail',
        )->forRead()));

        self::assertNotNull($gate->admit(new Entry('cn=a,dc=foo,dc=bar')));
    }

    public function test_a_reload_decides_the_entries_still_to_come(): void
    {
        $accessControl = new ReloadableAccessControl($this->allowing());
        $gate = $this->gate($accessControl);

        foreach (['cn=a,dc=foo,dc=bar', 'cn=b,dc=foo,dc=bar'] as $dn) {
            self::assertSame(
                ['cn', 'mail', 'userPassword'],
                $this->descriptions($gate->admit($this->person($dn))),
            );
        }

        $accessControl->replace($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'mail',
        )->forRead()));

        self::assertSame(
            ['cn', 'userPassword'],
            $this->descriptions($gate->admit($this->person('cn=c,dc=foo,dc=bar'))),
        );
    }

    public function test_every_match_is_admitted_when_the_identity_reads_each_type_the_filter_does_everywhere(): void
    {
        self::assertTrue($this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'userPassword',
        )->forRead()))->admitsEveryMatch());
    }

    public function test_not_every_match_is_admitted_when_a_type_the_filter_reads_is_withheld_on_some_entries(): void
    {
        self::assertFalse($this->gate($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::subtree('ou=hidden,dc=foo,dc=bar'),
            'cn',
        )->forRead()))->admitsEveryMatch());
    }

    public function test_a_reload_withholding_a_type_the_filter_reads_stops_admitting_every_match(): void
    {
        $accessControl = new ReloadableAccessControl($this->allowing());
        $gate = $this->gate($accessControl);

        self::assertTrue($gate->admitsEveryMatch());

        $accessControl->replace($this->allowing(AttributeRule::deny(
            Subject::anyone(),
            Target::any(),
            'cn',
        )->forRead()));

        self::assertFalse($gate->admitsEveryMatch());
    }

    /**
     * @param list<Attribute> $selected
     */
    private function gate(
        AccessControlInterface $accessControl,
        ?FilterInterface $filter = null,
        array $selected = [],
        bool $typesOnly = false,
    ): SearchResultGate {
        return $this->fromContainer(
            SearchResultGateFactory::class,
            [
                AccessControlInterface::class => $accessControl,
                FilterEvaluatorInterface::class => $this->mockEvaluator,
                LinkedLeafWitness::class => $this->fromContainer(LinkedLeafWitness::class),
            ],
        )->forRequest(
            (new SearchRequest(
                $filter ?? Filters::present('cn'),
                ...$selected,
            ))->setAttributesOnly($typesOnly),
            $this->token,
        );
    }

    private function allowing(AttributeRule ...$rules): RuleBasedAccessControl
    {
        return new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(Subject::anyone())],
            attributes: $rules,
        ));
    }

    private function person(string $dn): Entry
    {
        return new Entry(
            new Dn($dn),
            new Attribute(
                'cn',
                'a',
            ),
            new Attribute(
                'mail',
                'a@foo.bar',
            ),
            new Attribute(
                'userPassword',
                'secret',
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function descriptions(?Entry $entry): array
    {
        return array_values(array_map(
            static fn(Attribute $attribute): string => $attribute->getDescription(),
            $entry?->getAttributes() ?? [],
        ));
    }
}
