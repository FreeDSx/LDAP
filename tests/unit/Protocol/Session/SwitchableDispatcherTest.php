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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Session;

use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Exception\SessionNotResumedException;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\Session\SessionResumerInterface;
use FreeDSx\Ldap\Protocol\Session\SwitchableDispatcher;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SwitchableDispatcherTest extends TestCase
{
    private OpenedSession $session;

    private SwitchableDispatcher $subject;

    /**
     * @var list<string>
     */
    private array $steps = [];

    protected function setUp(): void
    {
        $this->session = new OpenedSession();
        $this->subject = new SwitchableDispatcher(
            $this->dispatcher('first'),
            $this->session,
        );
    }

    public function test_a_session_switches_once_and_only_before_its_next_request(): void
    {
        $this->dispatch();
        $this->subject->switchTo($this->resumer('second'));
        $beforeTheNextRequest = $this->steps;
        $this->dispatch();
        $this->dispatch();

        self::assertSame(
            [
                ['request to first'],
                [
                    'request to first',
                    'switch to second',
                    'request to second',
                    'request to second',
                ],
            ],
            [
                $beforeTheNextRequest,
                $this->steps,
            ],
        );
    }

    public function test_a_switch_asked_for_during_another_is_made_before_the_request(): void
    {
        $this->subject->switchTo($this->resumer(
            'second',
            fn() => $this->subject->switchTo($this->resumer('third')),
        ));

        $this->dispatch();

        self::assertSame(
            [
                'switch to second',
                'switch to third',
                'request to third',
            ],
            $this->steps,
        );
    }

    public function test_a_request_is_not_dispatched_when_the_session_cannot_switch(): void
    {
        $failure = new RuntimeException('The storage is busy.');
        $this->subject->switchTo($this->resumer(
            'second',
            static fn() => throw $failure,
        ));

        try {
            $this->dispatch();
            self::fail('The request was dispatched.');
        } catch (SessionNotResumedException $e) {
            self::assertSame(
                [$failure, ['switch to second']],
                [$e->getPrevious(), $this->steps],
            );
        }
    }

    private function dispatch(): void
    {
        $this->subject->dispatch(new LdapMessageRequest(
            1,
            Operations::whoami(),
        ));
    }

    private function dispatcher(string $name): RequestDispatcher
    {
        $dispatcher = $this->createStub(RequestDispatcher::class);
        $dispatcher
            ->method('dispatch')
            ->willReturnCallback(function () use ($name): void {
                $this->steps[] = 'request to ' . $name;
            });

        return $dispatcher;
    }

    /**
     * @param ?callable(): mixed $whileSwitching
     */
    private function resumer(
        string $name,
        ?callable $whileSwitching = null,
    ): SessionResumerInterface {
        $resumer = $this->createMock(SessionResumerInterface::class);
        $resumer
            ->method('resume')
            ->with($this->session)
            ->willReturnCallback(function () use ($name, $whileSwitching): RequestDispatcher {
                $this->steps[] = 'switch to ' . $name;
                if ($whileSwitching !== null) {
                    $whileSwitching();
                }

                return $this->dispatcher($name);
            });

        return $resumer;
    }
}
