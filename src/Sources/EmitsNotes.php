<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Sources;

use Ruvelo\SecurityAdvisories\Note;

/**
 * An advisory source (or a package list) that can say more than findings.
 * Optional: one that doesn't implement it works as before. The Scanner calls
 * notes() once after each find() (or packages()) and copies the result into
 * Report::$notes.
 */
interface EmitsNotes
{
    /**
     * The notes from the last find() or packages(), replaced on every call.
     *
     * @return list<Note>
     */
    public function notes(): array;
}
