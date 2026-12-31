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

namespace FreeDSx\Ldap\Server\Metrics\Store;

use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;

use function json_decode;
use function json_encode;
use function max;
use function min;

use const JSON_THROW_ON_ERROR;

/**
 * Holds the values one process records in its memory, and lists them together with what the others last published.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedFileMetricsStore implements MetricsStoreInterface
{
    public function __construct(
        private readonly SharedTexts $texts,
        private ArrayMetricsStore $own = new ArrayMetricsStore(),
    ) {}

    /**
     * Has this process record under the id from now on, and go on from what an earlier one published under it.
     *
     * @throws FileException
     */
    public function claim(int $process): void
    {
        $this->texts->claim($process);
        $this->own = new ArrayMetricsStore(self::decode($this->texts->own()));
    }

    /**
     * Has the process that forks the others correct what an ended one last published.
     *
     * @throws FileException
     */
    public function takeOver(int $process): void
    {
        $this->texts->takeOver($process);
        $this->own = new ArrayMetricsStore(self::decode($this->texts->own()));
    }

    /**
     * Lets the other processes read the values as they are now.
     *
     * @throws FileException
     */
    public function publish(): void
    {
        $this->texts->replace(json_encode(
            $this->own->rows(),
            JSON_THROW_ON_ERROR,
        ));
    }

    public function add(
        string $key,
        int $amount,
    ): void {
        $this->own->add(
            $key,
            $amount,
        );
    }

    public function set(
        string $key,
        int $value,
    ): void {
        $this->own->set(
            $key,
            $value,
        );
    }

    public function get(string $key): int
    {
        return $this->own->get($key);
    }

    public function remove(string $key): void
    {
        $this->own->remove($key);
    }

    public function rows(): array
    {
        $rows = $this->own->rows();
        foreach ($this->texts->ofOthers() as $text) {
            foreach (self::decode($text) as $key => $value) {
                $rows[$key] = isset($rows[$key])
                    ? self::merged(
                        $key,
                        $rows[$key],
                        $value,
                    )
                    : $value;
            }
        }

        return $rows;
    }

    /**
     * The earliest start and the latest reload count for the server, and the rest adds up.
     */
    private static function merged(
        string $key,
        int $one,
        int $other,
    ): int {
        return match ($key) {
            MetricKey::STARTED_AT => min(
                $one,
                $other,
            ),
            MetricKey::RELOADED_AT => max(
                $one,
                $other,
            ),
            default => $one + $other,
        };
    }

    /**
     * @return array<string, int>
     */
    private static function decode(string $text): array
    {
        if ($text === '') {
            return [];
        }

        /** @var array<string, int> $values */
        $values = json_decode(
            $text,
            true,
            flags: JSON_THROW_ON_ERROR,
        );

        return $values;
    }
}
