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

namespace FreeDSx\Ldap\Server\System\Files;

use function array_key_last;
use function array_map;
use function count;
use function str_repeat;
use function str_split;
use function strlen;

/**
 * A text for each process of a group that the others can read at any time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedTexts
{
    /**
     * One stays whole during a write, without a lock that would outlive a process killed while it holds it.
     */
    private const COPIES = 2;

    private const COPY_BYTES = 16_384;

    private const TEXT_BYTES = self::COPIES * self::COPY_BYTES;

    /**
     * @var list<SharedFile>
     */
    private array $files;

    private readonly int $processes;

    private int $process;

    private SharedFile $file;

    private int $number = 0;

    /**
     * @param non-empty-list<SharedFile> $files One for each process by its id, with the last for the one that forks them.
     * @throws FileException
     */
    public function __construct(array $files)
    {
        $this->files = $files;
        $this->processes = count($files);
        $this->process = array_key_last($files);
        $this->file = $files[$this->process];
        $this->file->write(
            0,
            str_repeat(
                "\0",
                $this->processes * self::TEXT_BYTES,
            ),
        );
    }

    /**
     * Has this process replace the text of the id from now on, and may be called only once.
     *
     * @throws FileException
     */
    public function claim(int $process): void
    {
        $this->file = $this->files[$process];
        // The files of the others would count against how many this process can have open.
        $this->files = [];
        $this->takeOver($process);
    }

    /**
     * Goes on from the last text of the id and has this process replace it from now on.
     *
     * @throws FileException
     */
    public function takeOver(int $process): void
    {
        $this->process = $process;
        $this->number = $this->latest($process)->number;
    }

    /**
     * @throws FileException
     */
    public function replace(string $text): void
    {
        $next = new NumberedText(
            $this->number + 1,
            $text,
        );
        $bytes = $next->toBytes();
        if (strlen($bytes) > self::COPY_BYTES) {
            throw new FileException('A text is too long to share between processes.');
        }

        $this->file->write(
            $this->process * self::TEXT_BYTES + $next->number % self::COPIES * self::COPY_BYTES,
            $bytes,
        );
        $this->number = $next->number;
    }

    /**
     * The last text of this process or of an earlier one with its id, empty before the first.
     *
     * @throws FileException
     */
    public function own(): string
    {
        return $this->latest($this->process)->text;
    }

    /**
     * The last text of every other process that has one.
     *
     * @return list<string>
     * @throws FileException
     */
    public function ofOthers(): array
    {
        $texts = [];
        for ($process = 0; $process < $this->processes; $process++) {
            $text = $process === $this->process
                ? ''
                : $this->latest($process)->text;
            if ($text !== '') {
                $texts[] = $text;
            }
        }

        return $texts;
    }

    /**
     * @throws FileException
     */
    private function latest(int $process): NumberedText
    {
        $copies = array_map(
            NumberedText::fromBytes(...),
            str_split(
                $this->file->read(
                    $process * self::TEXT_BYTES,
                    self::TEXT_BYTES,
                ),
                self::COPY_BYTES,
            ),
        );
        $latest = new NumberedText();
        foreach ($copies as $copy) {
            $latest = $copy->number > $latest->number
                ? $copy
                : $latest;
        }

        return $latest;
    }
}
