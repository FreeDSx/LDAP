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

use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;
use PHPUnit\Framework\TestCase;

use function str_repeat;

final class SharedTextsTest extends TestCase
{
    /**
     * @var non-empty-list<SharedFile>
     */
    private array $files;

    private SharedTexts $reader;

    private SharedTexts $subject;

    protected function setUp(): void
    {
        $this->files = SharedFile::openForEach(2);
        $this->reader = new SharedTexts($this->files);
        $this->subject = new SharedTexts($this->files);
        $this->subject->claim(0);
    }

    public function test_a_text_that_was_not_written_as_a_whole_leaves_the_one_before_it(): void
    {
        $this->subject->replace('first');
        $this->subject->replace('second');
        $withinTheSecond = 18;
        $this->files[1]->write(
            $withinTheSecond,
            '?',
        );

        self::assertSame(
            ['first'],
            $this->reader->ofOthers(),
        );
    }

    public function test_a_text_too_long_to_share_is_refused(): void
    {
        $this->expectException(FileException::class);

        $this->subject->replace(str_repeat(
            'x',
            16_384,
        ));
    }
}
