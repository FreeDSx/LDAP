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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Files;

use ErrorException;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;

final class AppendOnlyFileTest extends TestCase
{
    private string $path;

    private AppendOnlyFile $subject;

    private int $pauses = 0;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'append-test-',
        );
        self::assertIsString($path);
        $this->path = $path;
        $this->subject = AppendOnlyFile::fromPath($this->path);
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
        @unlink($this->rotatedPath());
    }

    public function test_it_appends_after_what_the_file_already_holds(): void
    {
        file_put_contents(
            $this->path,
            "existing\n",
        );

        $this->subject->append("first\n");
        $this->subject->append("second\n");

        self::assertSame(
            "existing\nfirst\nsecond\n",
            file_get_contents($this->path),
        );
    }

    public function test_it_starts_a_new_file_once_the_old_one_is_moved_away(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );

        $this->subject->append("second\n");

        self::assertSame(
            ["first\n", "second\n"],
            [
                file_get_contents($this->rotatedPath()),
                file_get_contents($this->path),
            ],
        );
    }

    public function test_it_appends_to_the_file_that_replaced_the_one_it_held(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );
        touch($this->path);

        $this->subject->append("second\n");

        self::assertSame(
            ["first\n", "second\n"],
            [
                file_get_contents($this->rotatedPath()),
                file_get_contents($this->path),
            ],
        );
    }

    public function test_it_recreates_a_moved_away_file_when_every_warning_throws(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );
        set_error_handler(static function (
            int $level,
            string $message,
        ): never {
            throw new ErrorException(
                $message,
                0,
                $level,
            );
        });

        try {
            $this->subject->append("second\n");
        } finally {
            restore_error_handler();
        }

        self::assertSame(
            "second\n",
            file_get_contents($this->path),
        );
    }

    public function test_a_clone_keeps_appending_after_the_original_reopens(): void
    {
        $this->subject->append("first\n");
        $clone = clone $this->subject;
        rename(
            $this->path,
            $this->rotatedPath(),
        );

        $this->subject->append("second\n");
        $clone->append("third\n");

        self::assertSame(
            "second\nthird\n",
            file_get_contents($this->path),
        );
    }

    public function test_a_serialized_copy_opens_the_file_itself(): void
    {
        $this->subject->append("first\n");
        $copy = unserialize(serialize($this->subject));
        self::assertInstanceOf(
            AppendOnlyFile::class,
            $copy,
        );

        $copy->append("second\n");

        self::assertSame(
            "first\nsecond\n",
            file_get_contents($this->path),
        );
    }

    public function test_it_throws_with_the_reason_when_the_file_cannot_be_opened(): void
    {
        $subject = AppendOnlyFile::fromPath(sys_get_temp_dir());

        $this->expectException(FileException::class);
        $this->expectExceptionMessage('Failed to open stream');

        $subject->append("first\n");
    }

    public function test_it_appends_once_another_holder_releases_the_lock(): void
    {
        $holder = $this->lockHeldElsewhere();
        $subject = AppendOnlyFile::fromPath(
            $this->path,
            new CallbackSleeper(static fn(): bool => flock(
                $holder,
                LOCK_UN,
            )),
        );

        $subject->append("first\n");

        self::assertSame(
            "first\n",
            file_get_contents($this->path),
        );
    }

    public function test_it_gives_up_after_two_seconds_when_the_lock_is_never_released(): void
    {
        $holder = $this->lockHeldElsewhere();
        $subject = $this->subjectWaitingHalfASecondPerPause();

        $isAppended = $this->isAppended(
            $subject,
            "first\n",
        );
        fclose($holder);

        self::assertSame(
            [false, 4],
            [$isAppended, $this->pauses],
        );
    }

    public function test_it_does_not_wait_again_while_the_lock_it_gave_up_on_stays_held(): void
    {
        $holder = $this->lockHeldElsewhere();
        $subject = $this->subjectWaitingHalfASecondPerPause();
        $this->isAppended(
            $subject,
            "first\n",
        );

        $isAppended = $this->isAppended(
            $subject,
            "second\n",
        );
        fclose($holder);

        self::assertSame(
            [false, 4],
            [$isAppended, $this->pauses],
        );
    }

    public function test_it_waits_for_a_new_holder_once_the_lock_it_gave_up_on_was_released(): void
    {
        $holder = $this->lockHeldElsewhere();
        $subject = $this->subjectWaitingHalfASecondPerPause();
        $this->isAppended(
            $subject,
            "first\n",
        );
        fclose($holder);
        $subject->append("second\n");
        $holder = $this->lockHeldElsewhere();

        $this->isAppended(
            $subject,
            "third\n",
        );
        fclose($holder);

        self::assertSame(
            ["second\n", 8],
            [
                file_get_contents($this->path),
                $this->pauses,
            ],
        );
    }

    public function test_it_appends_to_the_new_file_when_the_old_one_is_moved_away_during_the_wait(): void
    {
        $holder = $this->lockHeldElsewhere();
        $subject = AppendOnlyFile::fromPath(
            $this->path,
            new CallbackSleeper(function () use ($holder): void {
                flock(
                    $holder,
                    LOCK_UN,
                );
                rename(
                    $this->path,
                    $this->rotatedPath(),
                );
            }),
        );

        $subject->append("first\n");

        self::assertSame(
            ['', "first\n"],
            [
                file_get_contents($this->rotatedPath()),
                file_get_contents($this->path),
            ],
        );
    }

    private function subjectWaitingHalfASecondPerPause(): AppendOnlyFile
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');

        return AppendOnlyFile::fromPath(
            $this->path,
            new CallbackSleeper(function () use ($clock): void {
                $this->pauses++;
                $clock->setTo($clock->now()->modify('+500 milliseconds'));
            }),
            $clock,
        );
    }

    private function isAppended(
        AppendOnlyFile $subject,
        string $data,
    ): bool {
        try {
            $subject->append($data);
        } catch (FileException) {
            return false;
        }

        return true;
    }

    /**
     * @return resource
     */
    private function lockHeldElsewhere()
    {
        $holder = fopen(
            $this->path,
            'ab',
        );
        self::assertIsResource($holder);
        self::assertTrue(flock(
            $holder,
            LOCK_EX,
        ));

        return $holder;
    }

    private function rotatedPath(): string
    {
        return $this->path . '.1';
    }
}
