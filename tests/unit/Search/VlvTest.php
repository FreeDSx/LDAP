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

namespace Tests\Unit\FreeDSx\Ldap\Search;

use ArrayObject;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Search\Vlv;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Unit\FreeDSx\Ldap\TestFactoryTrait;

final class VlvTest extends TestCase
{
    use TestFactoryTrait;

    private Vlv $subject;

    private LdapClient&MockObject $mockClient;

    private SearchRequest&MockObject $mockSearch;

    protected function setUp(): void
    {
        $this->mockClient = $this->createMock(LdapClient::class);
        $this->mockSearch = $this->createMock(SearchRequest::class);

        $this->subject = new Vlv(
            $this->mockClient,
            $this->mockSearch,
            'cn',
        );
    }

    public function test_it_should_accept_a_sort_key_as_a_sort_argument(): void
    {
        $this->subject = new Vlv(
            $this->mockClient,
            $this->mockSearch,
            new SortKey('foo'),
        );

        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->anything(),
                $this->equalTo(new SortingControl(new SortKey('foo'))),
            )
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(50, 150, 0, 'foo')],
            ));

        $this->subject->getEntries();
    }

    public function test_it_should_accept_a_sort_control_as_a_sort_argument(): void
    {
        $this->subject = new Vlv(
            $this->mockClient,
            $this->mockSearch,
            new SortingControl(
                new SortKey('foo'),
                new SortKey('bar'),
            ),
        );

        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->anything(),
                $this->equalTo(new SortingControl(
                    new SortKey('foo'),
                    new SortKey('bar'),
                )),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(50, 150, 0, 'foo')],
            ));

        $this->subject->getEntries();
    }

    public function test_it_should_set_the_offset_using_startAt(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    offset: 1000,
                    count: 0,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(50, 150, 0, 'foo')],
            ));

        $this->subject->startAt(1000);
        $this->subject->getEntries();
    }

    public function test_it_should_set_the_offset_using_moveTo(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    offset: 1000,
                    count: 0,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(50, 150, 0, 'foo')],
            ));

        $this->subject->moveTo(1000);
        $this->subject->getEntries();
    }

    public function test_it_should_target_a_value_using_startAtValue(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    assertion: 'Smith',
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    50,
                    150,
                    0,
                    'foo',
                )],
            ));

        $this->subject->startAtValue('Smith');
        $this->subject->getEntries();
    }

    public function test_it_should_never_send_an_offset_below_one(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    offset: 1,
                    count: 0,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    1,
                    150,
                    0,
                    'foo',
                )],
            ));

        $this->subject->moveBackward(5);
        $this->subject->getEntries();
    }

    public function test_it_should_target_the_first_entry_at_zero_percent(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    offset: 1,
                    count: 100,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    1,
                    150,
                    0,
                    'foo',
                )],
            ));

        $this->subject->asPercentage();
        $this->subject->startAt(0);
        $this->subject->getEntries();
    }

    public function test_it_should_report_a_zero_percent_position_for_an_empty_list(): void
    {
        $this->mockClient
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    1,
                    0,
                    0,
                )],
            ));

        $this->subject->asPercentage();
        $this->subject->getEntries();

        self::assertSame(
            0,
            $this->subject->position(),
        );
    }

    public function test_it_should_report_a_target_past_the_end_of_the_list_as_one_hundred_percent(): void
    {
        $this->mockClient
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    11,
                    10,
                    0,
                )],
            ));

        $this->subject->asPercentage();
        $this->subject->getEntries();

        self::assertSame(
            100,
            $this->subject->position(),
        );
    }

    public function test_it_should_report_a_zero_percent_position_for_a_negative_list_size(): void
    {
        $this->mockClient
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(
                    1,
                    -5,
                    0,
                )],
            ));

        $this->subject->asPercentage();
        $this->subject->getEntries();

        self::assertSame(
            0,
            $this->subject->position(),
        );
    }

    public function test_it_should_send_a_zero_content_count_after_a_negative_list_size(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            1,
            -5,
            0,
        ));

        $this->subject->getEntries();
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 1,
                count: 0,
            ),
            $sent[1],
        );
    }

    public function test_it_should_keep_moving_forward_from_the_first_entry_after_moving_back_past_it(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            101,
            150,
            0,
        ));

        $this->subject->moveBackward(10);
        $this->subject->moveForward(100);
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 101,
                count: 0,
            ),
            $sent[0],
        );
    }

    public function test_it_should_send_a_zero_content_count_for_the_first_entry_of_a_one_entry_list(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            1,
            1,
            0,
        ));

        $this->subject->getEntries();
        $this->subject->startAt(1);
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 1,
                count: 0,
            ),
            $sent[1],
        );
    }

    public function test_it_should_leave_a_typedown_when_starting_at_an_offset(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            50,
            150,
            0,
        ));

        $this->subject->startAtValue('Smith');
        $this->subject->startAt(50);
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 50,
                count: 0,
            ),
            $sent[0],
        );
    }

    public function test_it_should_move_from_the_position_a_typedown_reached(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            42,
            150,
            0,
        ));

        $this->subject->startAtValue('Smith');
        $this->subject->getEntries();
        $this->subject->moveForward(5);
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 47,
                count: 150,
            ),
            $sent[1],
        );
    }

    public function test_it_should_send_back_the_context_id_of_the_last_response(): void
    {
        $sent = $this->sentControls(new VlvResponseControl(
            1,
            150,
            0,
            'ctx',
        ));

        $this->subject->getEntries();
        $this->subject->getEntries();

        self::assertEquals(
            new VlvControl(
                before: 0,
                after: 100,
                offset: 1,
                count: 150,
                contextId: 'ctx',
            ),
            $sent[1],
        );
    }

    public function test_it_should_return_null_on_position_if_nothing_has_happened(): void
    {
        self::assertNull($this->subject->position());
    }

    public function test_it_should_return_the_offset_on_a_call_to_position(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(250, 150, 0, 'foo')],
            ));

        $this->subject->getEntries();

        self::assertSame(
            250,
            $this->subject->position(),
        );
    }

    public function test_it_should_return_the_size_of_the_list_returned_from_the_server(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(0, 200, 0, 'foo')],
            ));

        $this->subject->getEntries();

        self::assertSame(
            200,
            $this->subject->listSize(),
        );
    }

    public function test_it_should_get_the_offset_returned_by_the_server_when_calling_list_offset(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(10, 200, 0, 'foo')],
            ));

        $this->subject->getEntries();

        self::assertSame(
            10,
            $this->subject->listOffset(),
        );
    }

    public function test_it_should_check_if_we_are_at_the_start_of_the_list(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(1, 200, 0, 'foo')],
            ));

        self::assertFalse($this->subject->isAtStartOfList());

        $this->subject->getEntries();

        self::assertTrue($this->subject->isAtStartOfList());
    }

    public function test_it_should_check_if_we_are_at_the_start_of_the_list_based_on_the_offset_and_before_value(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(101, 200, 0, 'foo')],
            ));

        $this->subject->beforePosition(100);

        self::assertFalse($this->subject->isAtStartOfList());

        $this->subject->getEntries();

        self::assertTrue($this->subject->isAtStartOfList());
    }

    public function test_it_should_check_if_we_are_at_the_end_of_the_list(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(200, 200, 0, 'foo')],
            ));

        self::assertFalse($this->subject->isAtEndOfList());

        $this->subject->getEntries();

        self::assertTrue($this->subject->isAtEndOfList());
    }

    public function test_it_should_check_if_we_are_at_the_end_of_the_list_based_on_the_offset_and_after_value(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(101, 200, 0, 'foo')],
            ));

        self::assertFalse($this->subject->isAtEndOfList());

        $this->subject->getEntries();

        self::assertTrue($this->subject->isAtEndOfList());
    }

    public function test_it_should_set_the_before_and_after_positions(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 25,
                    after: 75,
                    offset: 1,
                    count: 0,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(1, 200, 0, 'foo')],
            ));

        $this->subject->beforePosition(25);
        $this->subject->afterPosition(75);

        $this->subject->getEntries();
    }

    public function test_it_should_indicate_the_position_as_a_percentage_if_specified(): void
    {
        $this->mockClient
            ->expects($this->once())
            ->method('sendAndReceive')
            ->with(
                $this->anything(),
                $this->equalTo(new VlvControl(
                    before: 0,
                    after: 100,
                    offset: 1,
                    count: 100,
                )),
                $this->anything(),
            )->willReturn($this::makeSearchResponseFromEntries(
                controls: [new VlvResponseControl(150, 200, 0, 'foo')],
            ));

        $this->subject->asPercentage();
        $this->subject->getEntries();

        self::assertSame(
            75,
            $this->subject->position(),
        );
    }

    public function test_it_should_move_forward_as_a_percentage_if_specified(): void
    {
        $this->mockClient
            ->expects($this->atMost(2))
            ->method('sendAndReceive')
            ->willReturnOnConsecutiveCalls(
                $this::makeSearchResponseFromEntries(
                    controls: [new VlvResponseControl(1, 200, 0, 'foo')],
                ),
                $this::makeSearchResponseFromEntries(
                    controls: [new VlvResponseControl(20, 200, 0, 'foo')],
                ),
            );

        $this->subject->asPercentage();
        $this->subject->getEntries();

        $this->subject->moveForward(9);
        $this->subject->getEntries();

        self::assertSame(
            10,
            $this->subject->position(),
        );
        self::assertSame(
            20,
            $this->subject->listOffset(),
        );
    }

    public function test_it_should_move_backward_as_a_percentage_if_specified(): void
    {
        $this->mockClient
            ->expects($this->atMost(2))
            ->method('sendAndReceive')
            ->willReturnOnConsecutiveCalls(
                $this::makeSearchResponseFromEntries(
                    controls: [new VlvResponseControl(100, 200, 0, 'foo')],
                ),
                $this::makeSearchResponseFromEntries(
                    controls: [new VlvResponseControl(80, 200, 0, 'foo')],
                ),
            );

        $this->subject->asPercentage(true);
        $this->subject->startAt(50);

        $this->subject->getEntries();
        $this->subject->moveBackward(10);
        $this->subject->getEntries();

        self::assertSame(
            40,
            $this->subject->position(),
        );
        self::assertSame(
            80,
            $this->subject->listOffset(),
        );
    }

    /**
     * @return ArrayObject<int, VlvControl>
     */
    private function sentControls(VlvResponseControl $response): ArrayObject
    {
        /** @var ArrayObject<int, VlvControl> $sent */
        $sent = new ArrayObject();
        $this->mockClient
            ->method('sendAndReceive')
            ->willReturnCallback(function (
                SearchRequest $search,
                VlvControl $vlv,
            ) use ($sent, $response) {
                $sent[] = $vlv;

                return $this::makeSearchResponseFromEntries(
                    controls: [$response],
                );
            });

        return $sent;
    }
}
