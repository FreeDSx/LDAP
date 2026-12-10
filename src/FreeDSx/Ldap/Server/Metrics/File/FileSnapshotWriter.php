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

namespace FreeDSx\Ldap\Server\Metrics\File;

use FreeDSx\Ldap\Exception\MetricsSnapshotException;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\System\Files\FileException;

use function json_encode;
use function sprintf;

/**
 * Publishes a metrics snapshot to a file for another process to read.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class FileSnapshotWriter
{
    public function __construct(private SnapshotFile $file) {}

    /**
     * @throws MetricsSnapshotException when the location cannot be readied.
     */
    public function prepare(): void
    {
        $this->file->prepare();
    }

    /**
     * @throws MetricsSnapshotException when the snapshot cannot be published.
     */
    public function write(MetricsSnapshot $snapshot): void
    {
        $json = json_encode($snapshot->toArray());
        if ($json === false) {
            throw new MetricsSnapshotException('The metrics snapshot could not be encoded.');
        }

        try {
            $this->file->replaceContents($json);
        } catch (FileException $e) {
            throw new MetricsSnapshotException(
                sprintf(
                    'The metrics snapshot could not be published at "%s".',
                    $this->file->path(),
                ),
                0,
                $e,
            );
        }
    }

    public function remove(): void
    {
        $this->file->remove();
    }
}
